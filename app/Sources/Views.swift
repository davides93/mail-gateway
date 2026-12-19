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
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            verbatim(model.status).font(.headline)
            verbatim("Versione \(appVersion)").font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            if !model.message.isEmpty { verbatim(model.message).foregroundStyle(StatusColor.warning).textSelection(.enabled) }
            TabView(selection: $model.activeTab) {
                RequestsTab(model: model).tabItem { verbatim("Richieste") }.tag(AppTab.requests)
                ToolsTab(model: model).tabItem { verbatim("Strumenti") }.tag(AppTab.tools)
                AccountsTab(model: model).tabItem { verbatim("Caselle") }.tag(AppTab.accounts)
                HistoryTab(model: model).tabItem { verbatim("Cronologia") }.tag(AppTab.history)
                KeyTab(model: model).tabItem { verbatim("Chiave") }.tag(AppTab.key)
            }
        }
        .padding(16)
        .frame(minWidth: 760, minHeight: 760)
        .task { await model.start() }
        .announceOnChange(of: model.message) { $0 }
    }
}

private struct RequestsTab: View {
    @ObservedObject var model: Model
    @State private var armed: String?   // si può approvare solo ciò che è a video da almeno un secondo

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if model.connectionProblem == .unregisteredKey {
                GroupBox("Registrazione della chiave richiesta") {
                    VStack(alignment: .leading, spacing: 8) {
                        verbatim("Questa app ha generato le sue chiavi locali, ma non è ancora autorizzata dal servizio _mailgw.")
                            .fixedSize(horizontal: false, vertical: true)
                        verbatim("1. Copia il comando di registrazione qui sotto.\n2. Incollalo in Terminale e conferma con la password di amministratore.\n3. Attendi pochi secondi: questa schermata si aggiorna da sola appena la registrazione termina.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        HStack {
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
                }
                verbatim("Scade alle \(clock(item.expires)).").font(.caption)
                HStack {
                    // Nessun tasto predefinito: Invio non approva. Nessun «consenti sempre».
                    Button("Approva con Touch ID") { model.approve(item) }
                        .disabled(item.screen == nil || model.busy || armed != item.nonce)
                    Button("Rifiuta") { model.deny(item) }.disabled(model.busy)
                }
                .task(id: item.nonce) {
                    armed = nil
                    try? await Task.sleep(for: .seconds(1))
                    if !Task.isCancelled { armed = item.nonce }
                }
            }
            Spacer(minLength: 0)
            events
        }.padding(8)
    }

    @ViewBuilder private var events: some View {
        let approved = model.state?.approved ?? [], expired = model.state?.expired ?? []
        if !approved.isEmpty || !expired.isEmpty {
            Divider()
            ForEach(approved) { item in
                verbatim("Approvata, il bot non l'ha ancora ripetuta: \(toolName(item.op)) · \(item.requester) · "
                    + "entro le \(clock(item.expires))").font(.caption)
            }
            ForEach(expired.suffix(5).reversed()) { item in
                verbatim((item.approved ? "Scaduta SENZA essere eseguita (era approvata): " : "Scaduta senza risposta: ")
                    + "\(toolName(item.op)) · \(item.requester) · \(clock(item.expires))")
                    .font(.caption).foregroundStyle(item.approved ? StatusColor.warning : .secondary)
            }
        }
    }
}

private struct RequestView: View {
    let shown: Screen

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            verbatim(shown.operation).font(.title.bold())
            verbatim("Richiedente: \(requesterLabel(shown.requester))").font(.title3.bold())
            // Campi fissi: stanno sopra il corpo e il corpo non può spostarli.
            let list = VStack(alignment: .leading, spacing: 4) {
                ForEach(shown.fields, id: \.label) { field in
                    HStack(alignment: .top) {
                        verbatim(field.label).bold().frame(width: 130, alignment: .leading)
                        verbatim(field.values.isEmpty ? "—" : field.values.joined(separator: "\n"))
                            .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
            if shown.fields.reduce(0, { $0 + max(1, $1.values.count) }) > 12 {
                verbatim("⚠️ Elenco lungo: scorri per vedere tutti i campi e i destinatari.").foregroundStyle(StatusColor.warning)
                ScrollView { list }.frame(height: 260).border(StatusColor.warning)
            } else {
                list
            }
            if let body = shown.body {
                verbatim("Corpo del messaggio (testo non fidato)").font(.caption)
                ScrollView {
                    verbatim(body).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(8).frame(maxHeight: .infinity).background(.quaternary).border(.secondary)
            }
        }
    }
}

private struct ToolsTab: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            verbatim("Ogni cambio richiede il Touch ID.").font(.caption)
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
            Spacer()
        }.padding(8)
    }
}

private let shortNameFormatHint = "Lettere minuscole a-z, cifre 0-9, _ o -, max 20 caratteri"

private struct LabeledInputRow<Content: View>: View {
    let label: String
    let caption: String?
    let content: () -> Content

    init(_ label: String, caption: String? = nil, @ViewBuilder content: @escaping () -> Content) {
        self.label = label
        self.caption = caption
        self.content = content
    }

    var body: some View {
        LabeledContent {
            VStack(alignment: .leading, spacing: 2) {
                content()
                if let caption {
                    verbatim(caption)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        } label: {
            verbatim(label)
                .frame(width: 180, alignment: .leading)
        }
    }
}

private func isValidAccountName(_ name: String) -> Bool {
    name.range(of: "\\A[a-z0-9_-]{1,20}\\z", options: .regularExpression) != nil
}

private struct AccountsTab: View {
    @ObservedObject var model: Model
    @State private var removing: String?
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

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(model.accounts, id: \.self) { account in
                    AccountRow(
                        account: account,
                        busy: model.busy,
                        onReconnect: { provider, name, address, tenant in
                            model.connect(provider, name: name, address: address, tenant: tenant)
                        },
                        onDisconnect: { removing = $0 })
                }
                if model.accounts.isEmpty { verbatim("Nessuna casella.") }
                DisclosureGroup("Collega una casella", isExpanded: $showConnectAccount) {
                    VStack(alignment: .leading, spacing: 10) {
                        GroupBox("Gmail / Outlook (Microsoft 365)") { oauthConnect }
                        GroupBox("PEC") { pec }
                    }.padding(.top, 6)
                }
                DisclosureGroup("Configurazione app OAuth", isExpanded: $showOAuthConfig) {
                    oauthConfig.padding(.top, 6)
                }
            }.padding(8)
        }
        .onAppear {
            model.loadAccounts()
            showConnectAccount = !hasAccounts
            showOAuthConfig = !allProvidersConfigured
        }
        .onChange(of: model.state?.version) { model.loadAccounts() }
        .onChange(of: hasAccounts) { showConnectAccount = !hasAccounts }
        .onChange(of: allProvidersConfigured) { showOAuthConfig = !allProvidersConfigured }
        .onChange(of: provider) {
            clientID = ""
            clientSecret = ""
            replace = false
            name = ""
            address = ""
            msTenantMode = "consumers"
            msCustomTenant = ""
        }
        .announceOnChange(of: model.state?.accountResult ?? [], sanitized: true) {
            accountResultAnnouncement($0)
        }
        .confirmationDialog("Scollegare la casella \(visible(removing ?? ""))?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            Button("Scollega", role: .destructive) { if let removing { model.remove(removing) } }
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
        let nameValid = isValidAccountName(name)
        let missingTenant = provider == "microsoft" && resolvedMicrosoftTenant.isEmpty
        return VStack(alignment: .leading, spacing: 6) {
            LabeledInputRow("Fornitore") {
                Picker("Fornitore", selection: $provider) {
                    verbatim("Google").tag("google")
                    verbatim("Microsoft").tag("microsoft")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
            }
            LabeledInputRow("Nome breve", caption: shortNameFormatHint) {
                TextField("Nome breve", text: $name, prompt: verbatim("es. gmail1"))
                    .labelsHidden()
                    .accessibilityHint(verbatim(shortNameFormatHint))
            }
            if !name.isEmpty && !nameValid {
                verbatim("Nome non valido: usa solo a-z, 0-9, _ o - (max 20 caratteri).")
                    .font(.caption).foregroundStyle(StatusColor.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
            LabeledInputRow("Indirizzo") {
                TextField("Indirizzo", text: $address)
                    .labelsHidden()
            }
            if provider == "microsoft" {
                LabeledInputRow("Tipo di account Microsoft") {
                    Picker("Tipo di account Microsoft", selection: $msTenantMode) {
                        verbatim("Personale (consumers)").tag("consumers")
                        verbatim("Aziendale o scolastico (organizations)").tag("organizations")
                        verbatim("Qualsiasi account Microsoft (common)").tag("common")
                        verbatim("Tenant personalizzato (Entra ID)").tag("custom")
                    }
                    .labelsHidden()
                }
                if msTenantMode == "custom" {
                    LabeledInputRow("Tenant ID o dominio") {
                        TextField("Tenant ID o dominio", text: $msCustomTenant, prompt: verbatim("es. contoso.onmicrosoft.com"))
                            .labelsHidden()
                    }
                }
            }
            if !providerConfigured {
                verbatim("Prima configura l'app \(provider == "google" ? "Google" : "Microsoft") in «Configurazione app OAuth».")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button("Collega (Touch ID, poi login nel browser)") {
                model.connect(provider, name: name, address: address,
                              tenant: provider == "microsoft" ? resolvedMicrosoftTenant : nil) {
                    name = ""
                    address = ""
                    msCustomTenant = ""
                }
            }.disabled(model.busy || !providerConfigured || !nameValid || address.isEmpty || missingTenant)
        }.padding(6)
    }

    private var oauthConfig: some View {
        let current = model.providers.first { $0.name == provider }
        return VStack(alignment: .leading, spacing: 6) {
            LabeledInputRow("Fornitore") {
                Picker("Fornitore", selection: $provider) {
                    verbatim("Google").tag("google")
                    verbatim("Microsoft").tag("microsoft")
                }
                .pickerStyle(.segmented)
                .labelsHidden()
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
            if current?.configured == true { verbatim("App già configurata.").font(.caption) }
            LabeledInputRow("Client ID dell'app") {
                TextField("Client ID dell'app", text: $clientID)
                    .labelsHidden()
            }
            if current?.needsSecret == true {
                LabeledInputRow("Client secret") {
                    SecureField("Client secret", text: $clientSecret)
                        .labelsHidden()
                }
            }
            if current?.configured == true { Toggle("Sostituisci quella salvata", isOn: $replace) }
            Button("Salva l'app (Touch ID)") {
                model.saveProvider(provider, clientID: clientID, secret: clientSecret, replace: replace) {
                    clientID = ""
                    clientSecret = ""
                    replace = false
                }
            }.disabled(model.busy || clientID.isEmpty)
        }.padding(6)
    }

    private var pec: some View {
        let nameValid = isValidAccountName(pecName)
        return VStack(alignment: .leading, spacing: 6) {
            LabeledInputRow("Nome breve", caption: shortNameFormatHint) {
                TextField("Nome breve", text: $pecName, prompt: verbatim("es. pec"))
                    .labelsHidden()
                    .accessibilityHint(verbatim(shortNameFormatHint))
            }
            if !pecName.isEmpty && !nameValid {
                verbatim("Nome non valido: usa solo a-z, 0-9, _ o - (max 20 caratteri).")
                    .font(.caption).foregroundStyle(StatusColor.warning)
                    .fixedSize(horizontal: false, vertical: true)
            }
            LabeledInputRow("Indirizzo PEC") {
                TextField("Indirizzo PEC", text: $pecAddress)
                    .labelsHidden()
            }
            LabeledInputRow("Server") {
                Picker("Server", selection: $host) {
                    verbatim("—").tag("")
                    ForEach(model.pecHosts, id: \.self) { verbatim($0).tag($0) }
                }
                .labelsHidden()
            }
            LabeledInputRow("Cartella bozze") {
                Picker("Cartella bozze", selection: $folder) {
                    verbatim("—").tag("")
                    ForEach(model.draftFolders, id: \.self) { verbatim($0).tag($0) }
                }
                .labelsHidden()
            }
            LabeledInputRow("Password della casella") {
                SecureField("Password della casella", text: $password)
                    .labelsHidden()
            }
            Button("Aggiungi la PEC (Touch ID)") {
                model.addPEC(name: pecName, address: pecAddress, host: host, folder: folder, password: password) {
                    pecName = ""
                    pecAddress = ""
                    password = ""
                }
            }.disabled(model.busy || !nameValid || pecAddress.isEmpty || host.isEmpty || folder.isEmpty
                       || password.isEmpty)
        }.padding(6)
    }
}

private let outcomeNames = [
    "ok": "eseguita", "APPROVAL_PENDING": "in attesa di approvazione", "APPROVAL_DENIED": "rifiutata",
    "APPROVAL_EXPIRED": "scaduta senza risposta", "APPROVAL_UNUSED": "approvata ma mai eseguita",
    "MODE_OFF": "impostato su Spento", "MODE_FREE": "impostato su Libero", "MODE_ASK": "impostato su Chiedi",
    "PROVIDER_SAVED": "app del fornitore salvata", "ACCOUNT_SAVED": "casella collegata",
    "ACCOUNT_REMOVED": "casella scollegata",
]

private struct HistoryTab: View {
    @ObservedObject var model: Model

    var body: some View {
        VStack(alignment: .leading) {
            verbatim("Il richiedente è il nome dichiarato dal chiamante, non verificato.").font(.caption)
            List(model.history, id: \.self) { row in
                let outcome = row["outcome"] ?? ""
                verbatim([row["when"] ?? "", visible(row["requester"] ?? ""),
                          row["tool"] == "account" ? "Caselle" : toolName(row["tool"] ?? ""),
                          visible(row["account"] ?? ""), outcomeNames[outcome] ?? visible(outcome)]
                    .joined(separator: " · ")).textSelection(.enabled)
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
    @ObservedObject var model: Model
    @State private var confirmDelete = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Circle()
                    .fill(connectionColor)
                    .frame(width: 9, height: 9)
                verbatim(connectionLabel).font(.subheadline.weight(.medium))
            }
            GroupBox("Come registrare la chiave (una sola volta)") {
                VStack(alignment: .leading, spacing: 4) {
                    verbatim("1. Copia il comando di registrazione con il pulsante qui sotto.")
                    verbatim("2. Incollalo in Terminale ed eseguilo con la password di amministratore.")
                    verbatim("3. Torna qui: l'app verifica la connessione ogni 3 secondi e si attiva automaticamente.")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(6)
            }
            verbatim("Impronta: \(model.fingerprintText)")
                .font(.system(.body, design: .monospaced)).textSelection(.enabled)
            HStack {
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
            Spacer()
        }
        .padding(8)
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
