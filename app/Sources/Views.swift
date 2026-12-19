import SwiftUI

/// Tutto ciò che arriva da fuori passa da `visible` e da qui: nessuna interpretazione di markdown.
private func verbatim(_ text: String) -> Text { Text(verbatim: text) }

private func clock(_ epoch: Int) -> String {
    Date(timeIntervalSince1970: TimeInterval(epoch)).formatted(date: .omitted, time: .standard)
}

private let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "sconosciuta"

struct ContentView: View {
    @StateObject private var model = Model()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            verbatim(model.status).font(.headline)
            verbatim("Versione \(appVersion)").font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            if !model.message.isEmpty { verbatim(model.message).foregroundStyle(.orange).textSelection(.enabled) }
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
    }
}

private struct ConnectionStatusView: View {
    @ObservedObject var model: Model

    var body: some View {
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
    @ObservedObject var model: Model
    @State private var armed: String?   // si può approvare solo ciò che è a video da almeno un secondo

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let state = model.state {
                let pending = state.pending
                let approved = state.approved
                let expired = state.expired
                if pending.isEmpty && approved.isEmpty && expired.isEmpty {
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
                        verbatim(item.problem ?? "Richiesta non leggibile").foregroundStyle(.red)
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
                        try? await Task.sleep(nanoseconds: 1_000_000_000)
                        if !Task.isCancelled { armed = item.nonce }
                    }
                }
                Spacer(minLength: 0)
                events
            } else {
                ConnectionStatusView(model: model)
                Spacer(minLength: 0)
            }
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
                    .font(.caption).foregroundStyle(item.approved ? .orange : .secondary)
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
                verbatim("⚠️ Elenco lungo: scorri per vedere tutti i campi e i destinatari.").foregroundStyle(.orange)
                ScrollView { list }.frame(height: 260).border(.orange)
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
            if let state = model.state {
                verbatim("Ogni cambio richiede il Touch ID.").font(.caption)
                ForEach(toolNames, id: \.0) { tool, label in
                    let locked = state.locked.contains(tool)
                    HStack {
                        verbatim(label).frame(width: 180, alignment: .leading)
                        // Il selettore mostra ciò che dice il servizio, mai ciò che si è appena cliccato.
                        Picker("", selection: Binding(
                            get: { model.state?.modes[tool] ?? "off" },
                            set: { if $0 != model.state?.modes[tool] { model.setMode(tool, $0) } })) {
                            ForEach(modeNames, id: \.0) { verbatim($0.1).tag($0.0) }
                        }
                        .pickerStyle(.segmented).labelsHidden().frame(width: 260)
                        .disabled(model.busy || locked)
                        if locked { verbatim("bloccato dalla configurazione di sistema").font(.caption) }
                    }
                }
            } else {
                ConnectionStatusView(model: model)
            }
            Spacer()
        }.padding(8)
    }
}

private func oauthProvider(for type: String?) -> String? {
    switch type {
    case "gmail": return "google"
    case "outlook": return "microsoft"
    default: return nil
    }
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
    @State private var pecName = ""
    @State private var pecAddress = ""
    @State private var host = ""
    @State private var folder = ""
    @State private var password = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if model.state != nil {
                    if let accountsError = model.accountsError {
                        GroupBox("Elenco caselle non disponibile") {
                            VStack(alignment: .leading, spacing: 6) {
                                verbatim(accountsError)
                                    .foregroundStyle(.orange)
                                    .textSelection(.enabled)
                                    .fixedSize(horizontal: false, vertical: true)
                                Button("Riprova") { model.loadAccounts() }
                                    .disabled(model.state == nil || model.busy)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(6)
                        }
                    }
                    ForEach(model.accounts, id: \.self) { account in
                        HStack {
                            verbatim(["name", "type", "address", "status"].map { visible(account[$0] ?? "—") }
                                .joined(separator: " · ")).textSelection(.enabled)
                            Spacer()
                            if account["managed"] == "yes" {
                                if account["status"] == "needs_reauth",
                                   let provider = oauthProvider(for: account["type"]),
                                   let name = account["name"], !name.isEmpty,
                                   let address = account["address"], !address.isEmpty {
                                    Button("Ricollega (Touch ID)") {
                                        model.connect(provider, name: name, address: address)
                                    }.disabled(model.state == nil || model.busy)
                                }
                                Button("Scollega") { removing = account["name"] }.disabled(model.state == nil || model.busy)
                            }
                        }
                    }
                    if model.accountsError == nil && model.accounts.isEmpty {
                        if model.accountsLoaded {
                            verbatim("Nessuna casella collegata. Configura Gmail, Outlook o PEC nei moduli qui sotto per iniziare.")
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            verbatim("Caricamento delle caselle…")
                                .foregroundStyle(.secondary)
                        }
                    }
                    if let results = model.state?.accountResult, !results.isEmpty {
                        verbatim("Ultimo esito: " + results.map { visible($0) }.joined(separator: " ")).font(.caption)
                    }
                    GroupBox("Gmail / Outlook (solo conti Microsoft personali)") { oauth }
                    GroupBox("PEC") { pec }
                    Button("Aggiorna elenco") { model.loadAccounts() }
                        .disabled(model.state == nil || model.busy)
                } else {
                    ConnectionStatusView(model: model)
                }
            }.padding(8)
        }
        .onAppear { if model.state != nil { model.loadAccounts() } }
        .onChange(of: model.state?.version) { if model.state != nil { model.loadAccounts() } }
        .confirmationDialog("Scollegare la casella \(visible(removing ?? ""))?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            Button("Scollega", role: .destructive) { if let removing, model.state != nil { model.remove(removing) } }
        }
    }

    private var oauth: some View {
        let current = model.providers.first { $0.name == provider }
        return VStack(alignment: .leading, spacing: 6) {
            Picker("Fornitore", selection: $provider) {
                verbatim("Google").tag("google")
                verbatim("Microsoft").tag("microsoft")
            }.pickerStyle(.segmented)
            if provider == "google" {
                verbatim("Requisiti app Google: client OAuth «App desktop» con Gmail API e stato "
                    + "«In production» (in Test i token scadono dopo 7 giorni).")
                    .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                verbatim("Requisiti app Microsoft: solo conti personali, client pubblico, redirect "
                    + "http://localhost/oauth/callback, permessi Mail.ReadWrite e offline_access "
                    + "(senza Mail.Send).")
                    .font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if current?.configured == true { verbatim("App già configurata.").font(.caption) }
            TextField("Client ID dell'app", text: $clientID)
            if current?.needsSecret == true { SecureField("Client secret", text: $clientSecret) }
            if current?.configured == true { Toggle("Sostituisci quella salvata", isOn: $replace) }
            Button("Salva l'app (Touch ID)") {
                model.saveProvider(provider, clientID: clientID, secret: clientSecret, replace: replace)
                clientSecret = ""
            }.disabled(model.state == nil || model.busy || clientID.isEmpty)
            Divider()
            TextField("Nome breve (es. gmail1)", text: $name)
            TextField("Indirizzo", text: $address)
            Button("Collega (Touch ID, poi login nel browser)") {
                model.connect(provider, name: name, address: address)
            }.disabled(model.state == nil || model.busy || name.isEmpty || address.isEmpty)
        }.padding(6)
    }

    private var pec: some View {
        VStack(alignment: .leading, spacing: 6) {
            TextField("Nome breve (es. pec)", text: $pecName)
            TextField("Indirizzo PEC", text: $pecAddress)
            Picker("Server", selection: $host) {
                verbatim("—").tag("")
                ForEach(model.pecHosts, id: \.self) { verbatim($0).tag($0) }
            }
            Picker("Cartella bozze", selection: $folder) {
                verbatim("—").tag("")
                ForEach(model.draftFolders, id: \.self) { verbatim($0).tag($0) }
            }
            SecureField("Password della casella", text: $password)
            Button("Aggiungi la PEC (Touch ID)") {
                model.addPEC(name: pecName, address: pecAddress, host: host, folder: folder, password: password)
                password = ""
            }.disabled(model.state == nil || model.busy || pecName.isEmpty || pecAddress.isEmpty || host.isEmpty || folder.isEmpty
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
        VStack(alignment: .leading, spacing: 10) {
            if model.state != nil {
                verbatim("Il richiedente è il nome dichiarato dal chiamante, non verificato.").font(.caption)
                if let historyError = model.historyError {
                    GroupBox("Cronologia non disponibile") {
                        VStack(alignment: .leading, spacing: 6) {
                            verbatim(historyError)
                                .foregroundStyle(.orange)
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
                            verbatim("Nessun evento registrato nella cronologia. Le operazioni dei bot, le approvazioni e le modifiche a strumenti o caselle compariranno qui.")
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        } else {
                            verbatim("Caricamento della cronologia…")
                                .foregroundStyle(.secondary)
                        }
                    }
                    Spacer(minLength: 0)
                } else {
                    List(model.history, id: \.self) { row in
                        let outcome = row["outcome"] ?? ""
                        verbatim([row["when"] ?? "", visible(row["requester"] ?? ""),
                                  row["tool"] == "account" ? "Caselle" : toolName(row["tool"] ?? ""),
                                  visible(row["account"] ?? ""), outcomeNames[outcome] ?? visible(outcome)]
                            .joined(separator: " · ")).textSelection(.enabled)
                    }
                }
                HStack {
                    Button("Aggiorna") { model.loadHistory() }
                        .disabled(model.state == nil || model.busy)
                    Button("Carica più vecchie") { model.loadHistory(more: true) }
                        .disabled(model.state == nil || model.busy || !model.hasMoreHistory || model.history.isEmpty)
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
            let canRenew = model.canRenewSignature
            Button("Rinnova la firma (chiude l'app)") {
                model.renewSignature()
            }
            .disabled(!canRenew)
            if !canRenew {
                verbatim("Il rinnovo automatico è disponibile solo per le installazioni a utente singolo (script Rinnova.command non presente).")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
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
