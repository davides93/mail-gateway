import AppKit
import SwiftUI

/// Colori semantici di stato adattivi (Light/Dark e Aumenta contrasto) conformi a WCAG 2.2 AA/AAA.
enum StatusColor {
    static let success = Color(
        nsColor: dynamic(
            light: 0x166534,
            lightHighContrast: 0x0F4C25,
            dark: 0x4ADE80,
            darkHighContrast: 0x86EFAC
        ))

    static let warning = Color(
        nsColor: dynamic(
            light: 0x9A4700,
            lightHighContrast: 0x7A3500,
            dark: 0xFFB340,
            darkHighContrast: 0xFFC466
        ))

    static let error = Color(
        nsColor: dynamic(
            light: 0xB71C1C,
            lightHighContrast: 0x8E0000,
            dark: 0xFF6961,
            darkHighContrast: 0xFF9990
        ))

    private static func dynamic(
        light: UInt32,
        lightHighContrast: UInt32,
        dark: UInt32,
        darkHighContrast: UInt32
    ) -> NSColor {
        NSColor(name: nil) { appearance in
            switch appearance.bestMatch(from: [
                .accessibilityHighContrastDarkAqua,
                .accessibilityHighContrastAqua,
                .darkAqua,
                .vibrantDark,
                .aqua,
                .vibrantLight,
            ]) ?? .aqua {
            case .accessibilityHighContrastDarkAqua: return srgb(darkHighContrast)
            case .accessibilityHighContrastAqua: return srgb(lightHighContrast)
            case .darkAqua, .vibrantDark: return srgb(dark)
            default: return srgb(light)
            }
        }
    }

    private static func srgb(_ hex: UInt32) -> NSColor {
        NSColor(
            srgbRed: CGFloat((hex >> 16) & 0xFF) / 255.0,
            green: CGFloat((hex >> 8) & 0xFF) / 255.0,
            blue: CGFloat(hex & 0xFF) / 255.0,
            alpha: 1.0
        )
    }
}

/// Tutto ciò che arriva da fuori passa da `visible` e da qui: nessuna interpretazione di markdown.
private func verbatim(_ text: String) -> Text { Text(verbatim: text) }

private func clock(_ epoch: Int) -> String {
    Date(timeIntervalSince1970: TimeInterval(epoch)).formatted(date: .omitted, time: .standard)
}

private let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "sconosciuta"

struct ContentView: View {
    @Bindable var model: Model

    var body: some View {
        let pendingCount = model.state?.pending.count ?? 0
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 2) {
                    SectionHeading(model.status, level: .h1, font: .headline)
                    verbatim("Versione \(appVersion)").font(.caption).foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                if model.startupFailed {
                    Button("Riprova") { model.start() }
                } else if let activity = model.activeOperation {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        verbatim(activity).font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            if let banner = model.banner, banner.tab == model.activeTab {
                FeedbackBannerView(banner: banner) { model.dismissBanner() }
            }
            TabView(selection: $model.activeTab) {
                RequestsTab(model: model)
                    .tabItem { verbatim(pendingCount > 0 ? "Richieste (\(pendingCount))" : "Richieste") }
                    .tag(AppTab.requests)
                ToolsTab(model: model).tabItem { verbatim("Strumenti") }.tag(AppTab.tools)
                AccountsTab(model: model).tabItem { verbatim("Caselle") }.tag(AppTab.accounts)
                HistoryTab(model: model).tabItem { verbatim("Cronologia") }.tag(AppTab.history)
                KeyTab(model: model).tabItem { verbatim("Chiave") }.tag(AppTab.key)
            }
        }
        .padding(16)
        .frame(minWidth: 420, minHeight: 480)
        .onChange(of: model.activeTab) { model.dismissBanner() }
    }
}

private struct FeedbackBannerView: View {
    let banner: FeedbackBanner
    let onDismiss: () -> Void

    private var iconName: String {
        switch banner.severity {
        case .success: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    private var color: Color {
        switch banner.severity {
        case .success: return StatusColor.success
        case .warning: return StatusColor.warning
        case .error: return StatusColor.error
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: iconName)
                .foregroundStyle(color)
                .accessibilityHidden(true)
            verbatim(banner.text)
                .foregroundStyle(color)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 8)
            Button(action: onDismiss) {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
            .help("Chiudi avviso")
            .accessibilityLabel("Chiudi avviso")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(color.opacity(0.35), lineWidth: 1)
        )
    }
}

private struct ConnectionStatusView: View {
    let model: Model

    var body: some View {
        if model.connectionProblem == .unregisteredKey {
            GroupBox("Registrazione della chiave richiesta") {
                VStack(alignment: .leading, spacing: 8) {
                    verbatim(
                        "Questa app ha generato le sue chiavi locali, ma non è ancora autorizzata dal servizio _mailgw."
                    )
                    .fixedSize(horizontal: false, vertical: true)
                    verbatim(
                        "1. Copia il comando di registrazione qui sotto.\n2. Incollalo in Terminale e conferma con la password di amministratore.\n3. Attendi pochi secondi: questa schermata si aggiorna da sola appena la registrazione termina."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    AdaptiveActionRow {
                        Button("Copia comando di registrazione") { model.copyRegisterCommand() }
                            .disabled(model.registerCommand.isEmpty)
                        Button("Apri scheda Chiave") { model.activeTab = .key }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(6)
            }
        } else if model.connectionProblem == .serviceUnavailable {
            GroupBox("Servizio non raggiungibile") {
                VStack(alignment: .leading, spacing: 6) {
                    verbatim(
                        "Il servizio _mailgw non risponde sul socket locale. Verifica che sia installato e avviato; l'app riprova automaticamente ogni 3 secondi."
                    )
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(6)
            }
        } else {
            GroupBox("Stato del servizio") {
                VStack(alignment: .leading, spacing: 6) {
                    verbatim(model.status)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(6)
            }
        }
    }
}

private struct RequestsTab: View {
    @Bindable var model: Model
    @State private var armed: String?  // si può approvare solo ciò che è a video da almeno un secondo

    var body: some View {
        AdaptiveScrollContainer {
            if let state = model.state {
                let pending = state.pending
                let approved = state.approved
                let expired = state.expired
                if pending.isEmpty && approved.isEmpty && expired.isEmpty {
                    verbatim(
                        "Nessuna richiesta in attesa. Quando un bot chiede un'operazione in modalità «Chiedi», "
                            + "la richiesta comparirà qui per l'approvazione con Touch ID. Usa «Caselle» per collegare "
                            + "gli account e «Strumenti» per scegliere le operazioni consentite."
                    )
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
                if pending.count > 1 {
                    Picker("In attesa", selection: $model.selected) {
                        ForEach(pending) { item in
                            verbatim("\(toolName(item.op)) · \(item.requester) · scade alle \(clock(item.expires))")
                                .tag(String?.some(item.nonce))
                        }
                    }
                }
                if let item = pending.first(where: { $0.nonce == model.selected }) {
                    if let shown = item.screen {
                        RequestView(shown: shown).id(item.nonce)
                    } else {
                        verbatim(item.problem ?? "Richiesta non leggibile").foregroundStyle(StatusColor.error)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    ExpiryCountdownView(item: item)
                    AdaptiveActionRow {
                        // Nessun tasto predefinito: Invio non approva. Nessun «consenti sempre».
                        Button("Approva con Touch ID") { model.approve(item) }
                            .disabled(item.screen == nil || model.busy || armed != item.nonce)
                        Button("Rifiuta") { model.deny(item) }.disabled(model.busy)
                        Button("Estendi (+5 min)") { model.extend(item) }
                            .disabled(model.busy || item.extensionsLeft <= 0)
                        if model.busy {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                verbatim(model.busyLabel.isEmpty ? "Operazione in corso…" : model.busyLabel)
                                    .font(.caption).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        } else if item.screen != nil && armed != item.nonce {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                verbatim("Attendi 1 s per abilitare l'approvazione…")
                                    .font(.caption).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .task(id: item.nonce) {
                        armed = nil
                        try? await Task.sleep(for: .seconds(1))
                        if !Task.isCancelled { armed = item.nonce }
                    }
                }
                events
            } else {
                ConnectionStatusView(model: model)
            }
        }
    }

    @ViewBuilder private var events: some View {
        let approved = model.state?.approved ?? [], expired = model.state?.expired ?? []
        if !approved.isEmpty || !expired.isEmpty {
            Divider()
            ForEach(approved) { item in
                verbatim(
                    "Approvata, il bot non l'ha ancora ripetuta: \(toolName(item.op)) · \(item.requester) · "
                        + "entro le \(clock(item.expires))"
                ).font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(expired.suffix(5).reversed()) { item in
                verbatim(
                    (item.approved ? "Scaduta SENZA essere eseguita (era approvata): " : "Scaduta senza risposta: ")
                        + "\(toolName(item.op)) · \(item.requester) · \(clock(item.expires))"
                )
                .font(.caption).foregroundStyle(item.approved ? StatusColor.warning : .secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

private struct ExpiryCountdownView: View {
    let item: PendingItem
    @State private var announced: Set<String> = []

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = Int(ceil(TimeInterval(item.expires) - context.date.timeIntervalSince1970))
            let warningActive = (1...60).contains(remaining)
            let cycleKey = "\(item.nonce):\(item.expires)"
            VStack(alignment: .leading, spacing: 4) {
                verbatim("Scade alle \(clock(item.expires)).").font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                if warningActive {
                    let suffix =
                        item.extensionsLeft > 0
                        ? "Usa «Estendi (+5 min)» per avere più tempo (estensioni rimaste: \(item.extensionsLeft))."
                        : "Nessuna ulteriore estensione disponibile."
                    verbatim("⚠️ La richiesta scade tra \(remaining) s. \(suffix)")
                        .foregroundStyle(StatusColor.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .onAppear {
                announceIfNeeded(warningActive: warningActive, remaining: remaining, cycleKey: cycleKey)
            }
            .onChange(of: warningActive) { _, active in
                announceIfNeeded(warningActive: active, remaining: remaining, cycleKey: cycleKey)
            }
            .onChange(of: cycleKey) { _, key in
                announceIfNeeded(warningActive: warningActive, remaining: remaining, cycleKey: key)
            }
        }
    }

    private func announceIfNeeded(warningActive: Bool, remaining: Int, cycleKey: String) {
        guard warningActive, announced.insert(cycleKey).inserted else { return }
        let text =
            item.extensionsLeft > 0
            ? "Attenzione: la richiesta di approvazione scade tra \(remaining) secondi. Puoi usare Estendi per aggiungere 5 minuti."
            : "Attenzione: la richiesta di approvazione scade tra \(remaining) secondi. Nessuna ulteriore estensione disponibile."
        AccessibilityNotification.Announcement(text).post()
    }
}

private struct RequestView: View {
    let shown: Screen
    @ScaledMetric(relativeTo: .body) private var longListMinHeight: CGFloat = 180
    @ScaledMetric(relativeTo: .body) private var longListIdealHeight: CGFloat = 260
    @ScaledMetric(relativeTo: .body) private var longListMaxHeight: CGFloat = 340
    @ScaledMetric(relativeTo: .body) private var bodyMinHeight: CGFloat = 160
    @ScaledMetric(relativeTo: .body) private var bodyIdealHeight: CGFloat = 220

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionHeading(shown.operation, level: .h1, font: .title.bold(), sanitized: true)
            SectionHeading(
                "Richiedente: \(requesterLabel(shown.requester))", level: .h2, font: .title3.bold(), sanitized: true)
            // Campi fissi: stanno sopra il corpo e il corpo non può spostarli.
            let list = VStack(alignment: .leading, spacing: 4) {
                ForEach(shown.fields, id: \.label) { field in
                    MetadataFieldRow(label: field.label, values: field.values, sanitized: true)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
            if shown.fields.reduce(0, { $0 + max(1, $1.values.count) }) > 12 {
                verbatim("⚠️ Elenco lungo: scorri per vedere tutti i campi e i destinatari.").foregroundStyle(
                    StatusColor.warning
                )
                .fixedSize(horizontal: false, vertical: true)
                KeyboardScrollView(label: "Campi e destinatari della richiesta") {
                    list
                }
                .frame(minHeight: longListMinHeight, idealHeight: longListIdealHeight, maxHeight: longListMaxHeight)
                .border(StatusColor.warning)
            } else {
                list
            }
            if let body = shown.body {
                verbatim("Corpo del messaggio (testo non fidato)").font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                KeyboardScrollView(label: "Corpo del messaggio (testo non fidato)") {
                    verbatim(body).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(8)
                .frame(minHeight: bodyMinHeight, idealHeight: bodyIdealHeight, maxHeight: .infinity)
                .background(.quaternary)
                .border(.secondary)
            }
        }
    }
}

private struct ToolsTab: View {
    let model: Model

    var body: some View {
        AdaptiveScrollContainer {
            if let state = model.state {
                verbatim("Ogni cambio richiede il Touch ID.").font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                ForEach(toolNames, id: \.0) { tool, label in
                    let locked = state.locked.contains(tool)
                    ToolModeRow(
                        label: label,
                        modes: modeNames,
                        selection: Binding(
                            get: { model.state?.modes[tool] ?? "off" },
                            set: { if $0 != model.state?.modes[tool] { model.setMode(tool, $0) } }),
                        disabled: model.state == nil || model.busy || locked,
                        locked: locked)
                }
            } else {
                ConnectionStatusView(model: model)
            }
        }
    }
}

private struct LabeledInputRow<Content: View>: View {
    let label: String
    let isRequired: Bool
    let hint: String?
    let error: String?
    let content: () -> Content

    init(
        _ label: String,
        isRequired: Bool = false,
        hint: String? = nil,
        error: String? = nil,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.label = label
        self.isRequired = isRequired
        self.hint = hint
        self.error = error
        self.content = content
    }

    private var normalizedHint: String? {
        guard let hint else { return nil }
        let cleaned = visible(hint).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    var body: some View {
        let formattedError = labeledInputErrorMessage(error)
        AdaptiveLabeledRow(
            labelWidth: 180,
            alignment: normalizedHint == nil && formattedError == nil ? .center : .firstTextBaseline,
            minContentWidth: 180
        ) {
            verbatim(labeledInputDisplayLabel(label, isRequired: isRequired))
                .accessibilityHidden(true)
        } content: {
            VStack(alignment: .leading, spacing: 2) {
                content()
                    .accessibilityLabel(Text(verbatim: labeledInputAccessibilityLabel(label, isRequired: isRequired)))
                    .accessibilityHint(Text(verbatim: labeledInputAccessibilityHint(hint: hint, error: error)))
                if let formattedError {
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .accessibilityHidden(true)
                        verbatim(formattedError)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .font(.caption)
                    .foregroundStyle(StatusColor.error)
                }
                if let normalizedHint {
                    verbatim(normalizedHint)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private func isValidAccountName(_ name: String) -> Bool {
    name.range(of: "\\A[a-z0-9_-]{1,20}\\z", options: .regularExpression) != nil
}

/// Avviso sul nome breve mentre si scrive, mostrato come errore del campo.
private func liveShortNameError(_ name: String) -> String? {
    if name.isEmpty || isValidAccountName(name) { return nil }
    return "Nome non valido: usa solo a-z, 0-9, _ o - (max 20 caratteri)."
}

private func accountStatusColor(for status: String?) -> Color {
    switch status {
    case "needs_reauth": return StatusColor.warning
    case "ready": return .green
    default: return .secondary
    }
}

private struct AccountsTab: View {
    let model: Model
    @State private var removing: AccountItem?
    @State private var updatingPEC: String?
    @State private var reconnectPassword = ""
    @State private var provider = "google"
    @State private var clientID = ""
    @State private var clientSecret = ""
    @State private var replace = false
    @State private var name = ""
    @State private var address = ""
    @State private var msTenantMode = "consumers"
    @State private var msCustomTenant = ""
    @State private var pecName = ""
    @State private var pecAddress = ""
    @State private var host = ""
    @State private var folder = ""
    @State private var password = ""
    @State private var showConnectAccount = true
    @State private var showOAuthConfig = true

    private var hasAccounts: Bool { !model.accounts.isEmpty }
    private var allProvidersConfigured: Bool {
        !model.providers.isEmpty && model.providers.allSatisfy { $0.configured }
    }
    @FocusState private var focusedField: AccountFieldFocus?

    var body: some View {
        AdaptiveScrollContainer {
            if model.state != nil {
                OAuthFlowBanner(
                    flows: model.oauthFlows,
                    now: model.oauthNow,
                    busy: model.busy,
                    expiredMessage: model.expiredOAuthMessage,
                    onExtend: { model.extendOAuth($0) }
                )
                if let accountsError = model.accountsError {
                    GroupBox("Elenco caselle non disponibile") {
                        VStack(alignment: .leading, spacing: 6) {
                            verbatim(accountsError)
                                .foregroundStyle(StatusColor.warning)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                            Button("Riprova") { model.loadAccounts() }
                                .disabled(model.state == nil || model.busy)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(6)
                    }
                }
                ForEach(model.accounts) { account in
                    AccountRow(
                        account: account,
                        busy: model.state == nil || model.busy,
                        statusColor: accountStatusColor(for: account.status),
                        isUpdatingPEC: account.name != nil && updatingPEC == account.name,
                        reconnectPassword: $reconnectPassword,
                        onReconnect: { provider, name, address, tenant in
                            model.connect(provider, name: name, address: address, tenant: tenant, form: nil)
                        },
                        onTogglePECUpdate: { name in
                            if updatingPEC == name {
                                updatingPEC = nil
                                reconnectPassword = ""
                            } else {
                                updatingPEC = name
                                reconnectPassword = ""
                            }
                        },
                        onSavePECPassword: { name, address, host, folder, pwd in
                            reconnectPassword = ""
                            updatingPEC = nil
                            model.updatePECPassword(
                                name: name, address: address,
                                host: host, folder: folder, password: pwd)
                        },
                        onDisconnect: { removing = $0.name == nil ? nil : $0 })
                }
                if model.accountsError == nil && model.accounts.isEmpty {
                    if model.accountsLoaded {
                        verbatim(
                            "Nessuna casella collegata. Configura Gmail, Outlook o PEC nei moduli qui sotto per iniziare."
                        )
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    } else {
                        verbatim("Caricamento delle caselle…")
                            .foregroundStyle(.secondary)
                    }
                }
                let accountResultText = accountResultAnnouncement(model.state?.accountResult, sanitized: true)
                if !accountResultText.isEmpty {
                    let bannerText = model.banner.map {
                        "Ultimo esito: " + $0.text.trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                    let shownInBanner = model.banner?.tab == .accounts && bannerText == accountResultText
                    if !shownInBanner {
                        verbatim(accountResultText).font(.caption)
                            .fixedSize(horizontal: false, vertical: true)
                            .foregroundStyle(model.state?.accountResultOk == false ? StatusColor.error : .secondary)
                    }
                }
                DisclosureGroup("Collega una casella", isExpanded: $showConnectAccount) {
                    VStack(alignment: .leading, spacing: 10) {
                        GroupBox("Gmail / Outlook (Microsoft 365)") { oauthConnect }
                        GroupBox("PEC") { pec }
                    }.padding(.top, 6)
                }
                DisclosureGroup("Configurazione app OAuth", isExpanded: $showOAuthConfig) {
                    oauthConfig.padding(.top, 6)
                }
            } else {
                ConnectionStatusView(model: model)
            }
        }
        .onChange(of: model.validationFailureEvent) { _, failure in
            guard let failure else { return }
            let first = firstInvalidField(for: failure.form, in: failure.fieldErrors)
            focusAndAnnounce(form: failure.form, firstField: first, fieldErrors: failure.fieldErrors)
        }
        .onAppear {
            if model.state != nil { model.loadAccounts() }
            showConnectAccount = !hasAccounts
            showOAuthConfig = !allProvidersConfigured
        }
        .onChange(of: model.state?.version) { if model.state != nil { model.loadAccounts() } }
        .onChange(of: hasAccounts) { showConnectAccount = !hasAccounts }
        .onChange(of: allProvidersConfigured) { showOAuthConfig = !allProvidersConfigured }
        .onChange(of: provider) {
            model.clearFormErrors(.provider)
            model.clearFormErrors(.oauth)
            clientID = ""
            clientSecret = ""
            replace = false
            name = ""
            address = ""
            msTenantMode = "consumers"
            msCustomTenant = ""
        }
        .confirmationDialog(
            "Scollegare la casella \(removing?.displayName ?? "")?",
            isPresented: Binding(
                get: { removing != nil }, set: { if !$0 { removing = nil } })
        ) {
            Button("Scollega", role: .destructive) {
                if let name = removing?.name, model.state != nil {
                    if updatingPEC == name {
                        updatingPEC = nil
                        reconnectPassword = ""
                    }
                    model.remove(name)
                }
            }
        }
    }

    private func focusAndAnnounce(form: AccountFormID, firstField: String?, fieldErrors: [String: String]) {
        if let target = accountFieldFocus(form: form, field: firstField) {
            focusedField = target
        }
        let summary = formValidationAnnouncement(form: form, fieldErrors: fieldErrors)
        if !summary.isEmpty {
            VoiceOverAnnouncer.shared.reset()
            VoiceOverAnnouncer.shared.announce(summary, priority: .high)
        }
    }

    private var resolvedMicrosoftTenant: String {
        msTenantMode == "custom"
            ? msCustomTenant.trimmingCharacters(in: .whitespacesAndNewlines)
            : msTenantMode
    }

    private var oauthConnect: some View {
        let current = model.providers.first { $0.name == provider }
        let providerConfigured = current?.configured == true
        return VStack(alignment: .leading, spacing: 6) {
            verbatim(requiredFieldsLegend)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            LabeledInputRow("Fornitore") {
                AccessibleSegmentedPicker("Fornitore", selection: $provider) {
                    verbatim("Google").tag("google")
                    verbatim("Microsoft").tag("microsoft")
                }
            }
            LabeledInputRow(
                "Nome breve",
                isRequired: true,
                hint: shortNameFormatHint,
                error: model.fieldError(.oauth, field: "name") ?? liveShortNameError(name)
            ) {
                TextField(
                    "Nome breve", text: $name, prompt: verbatim(provider == "google" ? "es. gmail1" : "es. outlook1")
                )
                .labelsHidden()
                .focused($focusedField, equals: .oauthName)
                .onChange(of: name) { model.clearFieldError(.oauth, field: "name") }
            }
            LabeledInputRow(
                "Indirizzo",
                isRequired: true,
                error: model.fieldError(.oauth, field: "address")
            ) {
                TextField("Indirizzo", text: $address)
                    .labelsHidden()
                    .focused($focusedField, equals: .oauthAddress)
                    .onChange(of: address) { model.clearFieldError(.oauth, field: "address") }
            }
            if provider == "microsoft" {
                LabeledInputRow(
                    "Tipo di account Microsoft",
                    error: msTenantMode == "custom" ? nil : model.fieldError(.oauth, field: "tenant")
                ) {
                    Picker("Tipo di account Microsoft", selection: $msTenantMode) {
                        verbatim("Personale (consumers)").tag("consumers")
                        verbatim("Aziendale o scolastico (organizations)").tag("organizations")
                        verbatim("Qualsiasi account Microsoft (common)").tag("common")
                        verbatim("Tenant personalizzato (Entra ID)").tag("custom")
                    }
                    .labelsHidden()
                    .onChange(of: msTenantMode) { model.clearFieldError(.oauth, field: "tenant") }
                }
                if msTenantMode == "custom" {
                    LabeledInputRow(
                        "Tenant ID o dominio",
                        isRequired: true,
                        hint: microsoftTenantFormatHint,
                        error: model.fieldError(.oauth, field: "tenant")
                    ) {
                        TextField(
                            "Tenant ID o dominio", text: $msCustomTenant,
                            prompt: verbatim("es. contoso.onmicrosoft.com")
                        )
                        .labelsHidden()
                        .focused($focusedField, equals: .oauthTenant)
                        .onChange(of: msCustomTenant) { model.clearFieldError(.oauth, field: "tenant") }
                    }
                }
            }
            if !providerConfigured {
                verbatim(
                    "Prima configura l'app \(provider == "google" ? "Google" : "Microsoft") in «Configurazione app OAuth»."
                )
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            Button("Collega (Touch ID, poi login nel browser)") {
                let validation = validateOAuthForm(
                    provider: provider,
                    name: name,
                    address: address,
                    msTenantMode: msTenantMode,
                    msCustomTenant: msCustomTenant
                )
                guard validation.isValid else {
                    model.setFieldErrors(.oauth, errors: validation.fieldErrors)
                    focusAndAnnounce(
                        form: .oauth,
                        firstField: validation.firstInvalidField,
                        fieldErrors: validation.fieldErrors
                    )
                    return
                }
                model.clearFormErrors(.oauth)
                model.connect(
                    provider, name: name, address: address,
                    tenant: provider == "microsoft" ? resolvedMicrosoftTenant : nil
                ) {
                    name = ""
                    address = ""
                    msCustomTenant = ""
                }
            }.disabled(model.state == nil || model.busy || !providerConfigured)
        }.padding(6)
    }

    private var oauthConfig: some View {
        let current = model.providers.first { $0.name == provider }
        let needsSecret = current?.needsSecret == true
        let configured = current?.configured == true
        return VStack(alignment: .leading, spacing: 6) {
            verbatim(requiredFieldsLegend)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            LabeledInputRow("Fornitore") {
                Picker("Fornitore", selection: $provider) {
                    verbatim("Google").tag("google")
                    verbatim("Microsoft").tag("microsoft")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            if provider == "google" {
                verbatim(
                    "Requisiti app Google: client OAuth «App desktop» con Gmail API e stato "
                        + "«In production» (in Test i token scadono dopo 7 giorni)."
                )
                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            } else {
                verbatim(
                    "Requisiti app Microsoft: conti personali (consumers) o aziendali/scolastici "
                        + "Microsoft 365 / Entra ID (organizations, common o tenant personalizzato), "
                        + "client pubblico, redirect http://localhost/oauth/callback, permessi "
                        + "Mail.ReadWrite e offline_access (senza Mail.Send)."
                )
                .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            }
            if configured {
                verbatim("App già configurata.").font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
            }
            LabeledInputRow(
                "Client ID dell'app",
                isRequired: true,
                error: model.fieldError(.provider, field: "client_id")
            ) {
                TextField("Client ID dell'app", text: $clientID)
                    .labelsHidden()
                    .focused($focusedField, equals: .providerClientID)
                    .onChange(of: clientID) { model.clearFieldError(.provider, field: "client_id") }
            }
            if needsSecret {
                LabeledInputRow(
                    "Client secret",
                    isRequired: true,
                    error: model.fieldError(.provider, field: "client_secret")
                ) {
                    SecureField("Client secret", text: $clientSecret)
                        .labelsHidden()
                        .focused($focusedField, equals: .providerClientSecret)
                        .onChange(of: clientSecret) { model.clearFieldError(.provider, field: "client_secret") }
                }
            }
            if configured {
                LabeledInputRow(
                    "Conferma sostituzione",
                    isRequired: true,
                    error: model.fieldError(.provider, field: "replace")
                ) {
                    Toggle("Sostituisci quella salvata", isOn: $replace)
                        .focused($focusedField, equals: .providerReplace)
                        .onChange(of: replace) { model.clearFieldError(.provider, field: "replace") }
                }
            }
            Button("Salva l'app (Touch ID)") {
                let validation = validateProviderForm(
                    clientID: clientID,
                    clientSecret: clientSecret,
                    needsSecret: needsSecret,
                    configured: configured,
                    replace: replace
                )
                guard validation.isValid else {
                    model.setFieldErrors(.provider, errors: validation.fieldErrors)
                    focusAndAnnounce(
                        form: .provider,
                        firstField: validation.firstInvalidField,
                        fieldErrors: validation.fieldErrors
                    )
                    return
                }
                model.clearFormErrors(.provider)
                model.saveProvider(provider, clientID: clientID, secret: clientSecret, replace: replace) {
                    clientID = ""
                    clientSecret = ""
                    replace = false
                }
            }.disabled(model.state == nil || model.busy)
        }.padding(6)
    }

    private var pec: some View {
        VStack(alignment: .leading, spacing: 6) {
            verbatim(requiredFieldsLegend)
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            LabeledInputRow(
                "Nome breve",
                isRequired: true,
                hint: shortNameFormatHint,
                error: model.fieldError(.pec, field: "name") ?? liveShortNameError(pecName)
            ) {
                TextField("Nome breve", text: $pecName, prompt: verbatim("es. pec"))
                    .labelsHidden()
                    .focused($focusedField, equals: .pecName)
                    .onChange(of: pecName) { model.clearFieldError(.pec, field: "name") }
            }
            LabeledInputRow(
                "Indirizzo PEC",
                isRequired: true,
                error: model.fieldError(.pec, field: "address")
            ) {
                TextField("Indirizzo PEC", text: $pecAddress)
                    .labelsHidden()
                    .focused($focusedField, equals: .pecAddress)
                    .onChange(of: pecAddress) { model.clearFieldError(.pec, field: "address") }
            }
            LabeledInputRow(
                "Server",
                isRequired: true,
                error: model.fieldError(.pec, field: "host")
            ) {
                Picker("Server", selection: $host) {
                    verbatim("—").tag("")
                    ForEach(model.pecHosts, id: \.self) { verbatim($0).tag($0) }
                }
                .labelsHidden()
                .focused($focusedField, equals: .pecHost)
                .onChange(of: host) { model.clearFieldError(.pec, field: "host") }
            }
            LabeledInputRow(
                "Cartella bozze",
                isRequired: true,
                error: model.fieldError(.pec, field: "drafts_folder")
            ) {
                Picker("Cartella bozze", selection: $folder) {
                    verbatim("—").tag("")
                    ForEach(model.draftFolders, id: \.self) { verbatim($0).tag($0) }
                }
                .labelsHidden()
                .focused($focusedField, equals: .pecDraftsFolder)
                .onChange(of: folder) { model.clearFieldError(.pec, field: "drafts_folder") }
            }
            LabeledInputRow(
                "Password della casella",
                isRequired: true,
                error: model.fieldError(.pec, field: "password")
            ) {
                SecureField("Password della casella", text: $password)
                    .labelsHidden()
                    .focused($focusedField, equals: .pecPassword)
                    .onChange(of: password) { model.clearFieldError(.pec, field: "password") }
            }
            Button("Aggiungi la PEC (Touch ID)") {
                let validation = validatePECForm(
                    name: pecName,
                    address: pecAddress,
                    host: host,
                    folder: folder,
                    password: password
                )
                guard validation.isValid else {
                    model.setFieldErrors(.pec, errors: validation.fieldErrors)
                    focusAndAnnounce(
                        form: .pec,
                        firstField: validation.firstInvalidField,
                        fieldErrors: validation.fieldErrors
                    )
                    return
                }
                model.clearFormErrors(.pec)
                model.addPEC(name: pecName, address: pecAddress, host: host, folder: folder, password: password) {
                    pecName = ""
                    pecAddress = ""
                    password = ""
                }
            }.disabled(model.state == nil || model.busy)
        }.padding(6)
    }
}

private struct HistoryTab: View {
    let model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if model.state != nil {
                verbatim("Il richiedente è il nome dichiarato dal chiamante, non verificato.")
                    .font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                if let historyError = model.historyError {
                    GroupBox("Cronologia non disponibile") {
                        VStack(alignment: .leading, spacing: 6) {
                            verbatim(historyError)
                                .foregroundStyle(StatusColor.warning)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(6)
                    }
                }
                if model.history.isEmpty {
                    if model.historyError == nil {
                        if model.historyLoaded {
                            verbatim(
                                "Nessun evento registrato nella cronologia. Le operazioni dei bot, le approvazioni e le modifiche a strumenti o caselle compariranno qui."
                            )
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        } else {
                            verbatim("Caricamento della cronologia…")
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer(minLength: 0)
                } else {
                    List(model.history) { row in
                        verbatim(row.summary)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                AdaptiveActionRow {
                    Button("Aggiorna") { model.loadHistory() }
                        .disabled(model.busy || model.isLoadingHistory)
                    Button("Carica più vecchie") { model.loadHistory(more: true) }
                        .disabled(
                            model.busy || model.isLoadingHistory || !model.hasMoreHistory || model.history.isEmpty)
                    if model.isLoadingHistory {
                        ProgressView().controlSize(.small)
                        verbatim("Caricamento cronologia…").font(.caption).foregroundStyle(.secondary)
                    }
                }
            } else {
                ConnectionStatusView(model: model)
                Spacer()
            }
        }
        .padding(8)
        .onAppear { if model.state != nil { model.loadHistory() } }
        .onChange(of: model.state != nil) { if model.state != nil { model.loadHistory() } }
    }
}

private struct KeyTab: View {
    let model: Model
    @State private var confirmDelete = false

    var body: some View {
        AdaptiveScrollContainer {
            StatusDot(color: connectionColor, label: connectionLabel)
            GroupBox("Come registrare la chiave (una sola volta)") {
                VStack(alignment: .leading, spacing: 4) {
                    verbatim("1. Copia il comando di registrazione con il pulsante qui sotto.")
                        .fixedSize(horizontal: false, vertical: true)
                    verbatim("2. Incollalo in Terminale ed eseguilo con la password di amministratore.")
                        .fixedSize(horizontal: false, vertical: true)
                    verbatim("3. Torna qui: l'app verifica la connessione ogni 3 secondi e si attiva automaticamente.")
                        .fixedSize(horizontal: false, vertical: true)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(6)
            }
            verbatim("Impronta: \(model.fingerprintText)")
                .font(.system(.body, design: .monospaced)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            AdaptiveActionRow {
                Button("Copia comando di registrazione") { model.copyRegisterCommand() }
                    .disabled(model.registerCommand.isEmpty)
                Button("Prova la chiave") { model.testKey() }
                    .disabled(model.busy || model.registerCommand.isEmpty)
                Button("Elimina le chiavi") { confirmDelete = true }
                    .disabled(model.registerCommand.isEmpty && model.fingerprintText.isEmpty)
            }
            // Profilo gratuito: ogni 7 giorni. Lo script è di root e si apre in Terminale.
            let canRenew = model.canRenewSignature
            Button("Rinnova la firma (chiude l'app)") {
                model.renewSignature()
            }
            .disabled(!canRenew)
            if !canRenew {
                verbatim(
                    "Il rinnovo automatico è disponibile solo per le installazioni a utente singolo (script Rinnova.command non presente)."
                )
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
        }
        .confirmationDialog("Eliminare le chiavi?", isPresented: $confirmDelete) {
            Button("Elimina", role: .destructive) { model.deleteKeys() }
        }
    }

    private var connectionColor: Color {
        if model.state != nil { return .green }
        if model.connectionProblem == .unregisteredKey { return .orange }
        if model.connectionProblem == .serviceUnavailable { return .red }
        return .secondary
    }

    private var connectionLabel: String {
        if model.state != nil { return "Connesso al servizio _mailgw" }
        if model.connectionProblem == .unregisteredKey {
            return "In attesa di registrazione nel servizio _mailgw (controllo ogni 3 s)"
        }
        if model.connectionProblem == .serviceUnavailable { return "Servizio _mailgw non raggiungibile" }
        return model.status
    }
}
