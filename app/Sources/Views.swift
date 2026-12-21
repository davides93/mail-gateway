import AppKit
import SwiftUI

/// Colori semantici di stato adattivi (Light/Dark e Aumenta contrasto) conformi a WCAG 2.2 AA/AAA.
enum StatusColor {
    static let warning = Color(nsColor: dynamic(
        light: 0x9A4700,
        lightHighContrast: 0x7A3500,
        dark: 0xFFB340,
        darkHighContrast: 0xFFC466
    ))

    static let error = Color(nsColor: dynamic(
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
        VStack(alignment: .leading, spacing: 8) {
            verbatim(model.status).font(.headline).fixedSize(horizontal: false, vertical: true)
            verbatim("Versione \(appVersion)").font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if !model.message.isEmpty {
                verbatim(model.message)
                    .foregroundStyle(model.messageIsError ? StatusColor.error : StatusColor.warning)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            TabView(selection: $model.activeTab) {
                RequestsTab(model: model).tabItem { verbatim("Richieste") }.tag(AppTab.requests)
                ToolsTab(model: model).tabItem { verbatim("Strumenti") }.tag(AppTab.tools)
                AccountsTab(model: model).tabItem { verbatim("Caselle") }.tag(AppTab.accounts)
                HistoryTab(model: model).tabItem { verbatim("Cronologia") }.tag(AppTab.history)
                KeyTab(model: model).tabItem { verbatim("Chiave") }.tag(AppTab.key)
            }
        }
        .padding(16)
        .frame(minWidth: 420, minHeight: 480)
        .task { await model.start() }
        .announceOnChange(of: model.message) { $0 }
    }
}

private struct RequestsTab: View {
    @Bindable var model: Model
    @State private var armed: String?   // si può approvare solo ciò che è a video da almeno un secondo

    var body: some View {
        AdaptiveScrollContainer {
            if model.connectionProblem == .unregisteredKey {
                GroupBox("Registrazione della chiave richiesta") {
                    VStack(alignment: .leading, spacing: 8) {
                        verbatim("Questa app ha generato le sue chiavi locali, ma non è ancora autorizzata dal servizio _mailgw.")
                            .fixedSize(horizontal: false, vertical: true)
                        verbatim("1. Copia il comando di registrazione qui sotto.\n2. Incollalo in Terminale e conferma con la password di amministratore.\n3. Attendi pochi secondi: questa schermata si aggiorna da sola appena la registrazione termina.")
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
                        verbatim("Il servizio _mailgw non risponde sul socket locale. Verifica che sia installato e avviato; l'app riprova automaticamente ogni 3 secondi.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(6)
                }
            }
            let pending = model.state?.pending ?? []
            let approved = model.state?.approved ?? []
            let expired = model.state?.expired ?? []
            if model.connectionProblem == nil && pending.isEmpty && approved.isEmpty && expired.isEmpty {
                verbatim("Nessuna richiesta in attesa. Quando un bot chiede un'operazione in modalità «Chiedi», "
                    + "la richiesta comparirà qui per l'approvazione con Touch ID. Usa «Caselle» per collegare "
                    + "gli account e «Strumenti» per scegliere le operazioni consentite.")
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
                if let shown = item.screen { RequestView(shown: shown).id(item.nonce) } else {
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
                }
                .task(id: item.nonce) {
                    armed = nil
                    try? await Task.sleep(for: .seconds(1))
                    if !Task.isCancelled { armed = item.nonce }
                }
            }
            events
        }
    }

    @ViewBuilder private var events: some View {
        let approved = model.state?.approved ?? [], expired = model.state?.expired ?? []
        if !approved.isEmpty || !expired.isEmpty {
            Divider()
            ForEach(approved) { item in
                verbatim("Approvata, il bot non l'ha ancora ripetuta: \(toolName(item.op)) · \(item.requester) · "
                    + "entro le \(clock(item.expires))").font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(expired.suffix(5).reversed()) { item in
                verbatim((item.approved ? "Scaduta SENZA essere eseguita (era approvata): " : "Scaduta senza risposta: ")
                    + "\(toolName(item.op)) · \(item.requester) · \(clock(item.expires))")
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
                if warningActive {
                    let suffix = item.extensionsLeft > 0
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
        let text = item.extensionsLeft > 0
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
            verbatim(shown.operation).font(.title.bold())
                .fixedSize(horizontal: false, vertical: true)
            verbatim("Richiedente: \(requesterLabel(shown.requester))").font(.title3.bold())
                .fixedSize(horizontal: false, vertical: true)
            // Campi fissi: stanno sopra il corpo e il corpo non può spostarli.
            let list = VStack(alignment: .leading, spacing: 4) {
                ForEach(shown.fields, id: \.label) { field in
                    AdaptiveLabeledRow(labelWidth: 130, alignment: .top, minContentWidth: 240) {
                        verbatim(field.label).bold()
                    } content: {
                        verbatim(field.values.isEmpty ? "—" : field.values.joined(separator: "\n"))
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
            if shown.fields.reduce(0, { $0 + max(1, $1.values.count) }) > 12 {
                verbatim("⚠️ Elenco lungo: scorri per vedere tutti i campi e i destinatari.").foregroundStyle(StatusColor.warning)
                    .fixedSize(horizontal: false, vertical: true)
                ScrollView { list }
                    .frame(minHeight: longListMinHeight, idealHeight: longListIdealHeight, maxHeight: longListMaxHeight)
                    .border(StatusColor.warning)
            } else {
                list
            }
            if let body = shown.body {
                verbatim("Corpo del messaggio (testo non fidato)").font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
                ScrollView {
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
            verbatim("Ogni cambio richiede il Touch ID.").font(.caption)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(toolNames, id: \.0) { tool, label in
                let locked = model.state?.locked.contains(tool) ?? false
                ToolModeRow(
                    label: label,
                    modes: modeNames,
                    selection: Binding(
                        get: { model.state?.modes[tool] ?? "off" },
                        set: { if $0 != model.state?.modes[tool] { model.setMode(tool, $0) } }),
                    disabled: model.state == nil || model.busy || locked,
                    locked: locked)
            }
        }
    }
}

private struct AccountsTab: View {
    let model: Model
    @State private var removing: AccountItem?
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
    @FocusState private var focusedField: AccountFieldFocus?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(model.accounts) { account in
                    AccountRow(
                        account: account,
                        busy: model.busy,
                        onReconnect: { provider, name, address, tenant in
                            model.connect(provider, name: name, address: address, tenant: tenant)
                        },
                        onDisconnect: { removing = $0.name == nil ? nil : $0 })
                }
                if model.accounts.isEmpty { verbatim("Nessuna casella.") }
                let accountResultText = accountResultAnnouncement(model.state?.accountResult, sanitized: true)
                if !accountResultText.isEmpty {
                    verbatim(accountResultText)
                        .font(.caption)
                        .foregroundStyle(model.state?.accountResultOk == false ? StatusColor.error : .secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                GroupBox("Gmail / Outlook (Microsoft 365)") { oauth }
                GroupBox("PEC") { pec }
                Button("Aggiorna elenco") { model.loadAccounts() }
            }.padding(8)
        }
        .onAppear { model.loadAccounts() }
        .onChange(of: model.state?.version) { model.loadAccounts() }
        .onChange(of: model.validationFailureEvent) { _, failure in
            guard let failure else { return }
            let first = firstInvalidField(for: failure.form, in: failure.fieldErrors)
            focusAndAnnounce(form: failure.form, firstField: first, fieldErrors: failure.fieldErrors)
        }
        .announceOnChange(of: model.state?.accountResult ?? [], sanitized: true) {
            accountResultAnnouncement($0, sanitized: true)
        }
        .confirmationDialog("Scollegare la casella \(removing?.displayName ?? "")?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            Button("Scollega", role: .destructive) { if let name = removing?.name { model.remove(name) } }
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

    private var oauth: some View {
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
            .onChange(of: provider) {
                model.clearFormErrors(.provider)
                model.clearFormErrors(.oauth)
            }
            if provider == "google" {
                verbatim("Requisiti app Google: client OAuth «App desktop» con Gmail API e stato "
                    + "«In production» (in Test i token scadono dopo 7 giorni).")
                    .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                verbatim("Requisiti app Microsoft: conti personali (consumers) o aziendali/scolastici "
                    + "Microsoft 365 / Entra ID (organizations, common o tenant personalizzato), "
                    + "client pubblico, redirect http://localhost/oauth/callback, permessi "
                    + "Mail.ReadWrite e offline_access (senza Mail.Send).")
                    .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if configured { verbatim("App già configurata.").font(.caption) }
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
                model.saveProvider(provider, clientID: clientID, secret: clientSecret, replace: replace)
                clientSecret = ""
            }.disabled(model.busy)
            Divider()
            LabeledInputRow(
                "Nome breve",
                isRequired: true,
                hint: shortNameFormatHint,
                error: model.fieldError(.oauth, field: "name")
            ) {
                TextField("Nome breve", text: $name, prompt: verbatim("es. gmail1"))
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
                        TextField("Tenant ID o dominio", text: $msCustomTenant, prompt: verbatim("es. contoso.onmicrosoft.com"))
                            .labelsHidden()
                            .focused($focusedField, equals: .oauthTenant)
                            .onChange(of: msCustomTenant) { model.clearFieldError(.oauth, field: "tenant") }
                    }
                }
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
                model.connect(provider, name: name, address: address,
                              tenant: provider == "microsoft" ? resolvedMicrosoftTenant : nil)
            }.disabled(model.busy)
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
                error: model.fieldError(.pec, field: "name")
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
                model.addPEC(name: pecName, address: pecAddress, host: host, folder: folder, password: password)
                password = ""
            }.disabled(model.busy)
        }.padding(6)
    }
}

private struct HistoryTab: View {
    let model: Model

    var body: some View {
        VStack(alignment: .leading) {
            verbatim("Il richiedente è il nome dichiarato dal chiamante, non verificato.").font(.caption)
            List(model.history) { row in
                verbatim(row.summary).textSelection(.enabled)
            }
            HStack {
                Button("Aggiorna") { model.loadHistory() }
                Button("Carica più vecchie") { model.loadHistory(more: true) }
            }
        }
        .padding(8)
        .onAppear { model.loadHistory() }
    }
}

private struct KeyTab: View {
    let model: Model
    @State private var confirmDelete = false
    @ScaledMetric(relativeTo: .subheadline) private var statusDotSize: CGFloat = 9

    var body: some View {
        AdaptiveScrollContainer {
            HStack(spacing: 8) {
                Circle()
                    .fill(connectionColor)
                    .frame(width: statusDotSize, height: statusDotSize)
                verbatim(connectionLabel).font(.subheadline.weight(.medium))
                    .fixedSize(horizontal: false, vertical: true)
            }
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
                Button("Prova la chiave") { model.testKey() }.disabled(model.busy)
                Button("Elimina le chiavi") { confirmDelete = true }
            }
            // Profilo gratuito: ogni 7 giorni. Lo script è di root e si apre in Terminale.
            Button("Rinnova la firma (chiude l'app)") {
                let renew = URL(filePath: "/Library/Application Support/mailgw-app/Rinnova.command", directoryHint: .notDirectory)
                if NSWorkspace.shared.open(renew) { NSApplication.shared.terminate(nil) }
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
