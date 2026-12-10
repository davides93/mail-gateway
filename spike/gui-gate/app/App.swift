@preconcurrency import LocalAuthentication
import SwiftUI

struct Pending {
    let nonce: String, op: String, requester: String, details: String, expires: Int
    let screen: Screen?
    let problem: String?
}

/// Dove sta il servizio. Solo la build demo accetta altri valori dalla riga di comando.
func configuredServer() -> Server? {
    #if DEMO
    let args = CommandLine.arguments
    guard let i = args.firstIndex(of: "--socket"), i + 1 < args.count else { return nil }
    return Server(socket: args[i + 1], uid: getuid())
    #else
    guard let service = getpwnam("_mailgw") else { return nil }
    return Server(socket: "/var/db/mailgw-spike-run/gate.sock", uid: service.pointee.pw_uid)
    #endif
}

#if DEMO
let makeKeys: () -> KeyStore = { DemoKeys() }
#else
let makeKeys: () -> KeyStore = { KeychainKeys() }
#endif

private func quoted(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }

@MainActor
final class Model: ObservableObject {
    @Published var status = "Avvio…"
    @Published var pending: Pending?
    @Published var fingerprintText = ""
    @Published var registerCommand = ""
    private let keys = makeKeys()
    private let server = configuredServer()
    var keyKind: String { keys.kind }

    func start() async {
        do {
            let approval = try keys.publicDER(.approval), channel = try keys.publicDER(.channel)
            fingerprintText = fingerprint(approval: approval, channel: channel)
            registerCommand = "/usr/bin/sudo " + quoted("/Library/Application Support/mailgw-spike/bin/register-key")
                + " \(approval.base64EncodedString()) \(channel.base64EncodedString())"
            #if DEMO
            if let server {
                let folder = URL(fileURLWithPath: server.socket).deletingLastPathComponent()
                let data = try JSONSerialization.data(withJSONObject: [
                    "approval": approval.base64EncodedString(), "channel": channel.base64EncodedString()])
                try data.write(to: folder.appendingPathComponent("keys.json"), options: .atomic)
            }
            #endif
        } catch {
            status = "Chiavi non disponibili: \(error.localizedDescription)"
            return
        }
        guard server != nil else { status = "Servizio non configurato su questo Mac."; return }
        while !Task.isCancelled {
            refresh()
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
    }

    /// Messaggio dell'app firmato con la chiave di canale (silenziosa).
    private func authorized(_ op: String, action: String, nonce: String) throws -> [String: Any] {
        let ts = Int(Date().timeIntervalSince1970)
        var generator = SystemRandomNumberGenerator()
        let salt = (0..<16).map { _ in String(format: "%02x", UInt8.random(in: .min ... .max, using: &generator)) }.joined()
        let signature = try keys.sign(.channel, appMessage(action: action, nonce: nonce, ts: ts, salt: salt),
                                      context: LAContext())
        return ["op": op, "ts": ts, "salt": salt, "signature": signature.base64EncodedString()]
    }

    private func refresh() {
        guard let server else { return }
        do {
            let list = try call(server, authorized("approval_list", action: "list", nonce: "-"))["pending"] as? [[String: Any]] ?? []
            // La richiesta mostrata resta ferma finché è in attesa: nessuno scambio sotto il dito.
            if let current = pending, list.contains(where: { $0["nonce"] as? String == current.nonce }) { return }
            pending = list.first.flatMap(parse)
            status = pending == nil ? "Nessuna richiesta in attesa." : "Richiesta in attesa (\(list.count))."
        } catch {
            pending = nil
            status = "Servizio: \(error.localizedDescription)"
        }
    }

    private func parse(_ item: [String: Any]) -> Pending? {
        guard let nonce = item["nonce"] as? String, let op = item["op"] as? String,
              let requester = item["requester"] as? String, let details = item["details"] as? String,
              let expires = item["expires"] as? Int else { return nil }
        do {
            return Pending(nonce: nonce, op: op, requester: requester, details: details, expires: expires,
                           screen: try screen(op: op, requester: requester, details: details), problem: nil)
        } catch {
            return Pending(nonce: nonce, op: op, requester: requester, details: details, expires: expires,
                           screen: nil, problem: error.localizedDescription)
        }
    }

    func approve() {
        guard let item = pending, let shown = item.screen, let server else { return }
        let message = approvalMessage(requester: item.requester, op: item.op, details: item.details,
                                      nonce: item.nonce, expires: item.expires)
        let context = LAContext()  // nuovo a ogni firma: nessuna autorizzazione riutilizzata
        context.localizedReason = shown.touchID
        context.localizedFallbackTitle = ""  // niente «Usa password»
        let keys = keys
        status = "In attesa di Touch ID…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result {
                let signature = try keys.sign(.approval, message, context: context)
                _ = try call(server, ["op": "approval_approve", "nonce": item.nonce,
                                      "signature": signature.base64EncodedString()])
            }
            DispatchQueue.main.async {
                switch result {
                case .success: self.pending = nil; self.status = "✅ Approvata"
                case .failure(let error): self.status = "Non approvata: \(error.localizedDescription)"
                }
            }
        }
    }

    func deny() {
        guard let item = pending, let server else { return }
        do {
            var request = try authorized("approval_deny", action: "deny", nonce: item.nonce)
            request["nonce"] = item.nonce
            _ = try call(server, request)
            pending = nil
            status = "Rifiutata."
        } catch {
            status = "Rifiuto non riuscito: \(error.localizedDescription)"
        }
    }

    func testKey() {
        let context = LAContext()
        context.localizedReason = "provare la chiave di approvazione di Mail Gateway"
        context.localizedFallbackTitle = ""
        let keys = keys
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result { try keys.sign(.approval, Data("prova".utf8), context: context) }
            DispatchQueue.main.async {
                switch result {
                case .success: self.status = "✅ La chiave firma con il Touch ID."
                case .failure(let error): self.status = "Nessuna firma: \(error.localizedDescription)"
                }
            }
        }
    }

    func deleteKeys() {
        do {
            try keys.deleteAll()
            pending = nil
            fingerprintText = ""
            registerCommand = ""
            status = "Chiavi eliminate. Chiudi l'app."
        } catch {
            status = error.localizedDescription
        }
    }
}

private func verbatim(_ text: String) -> Text { Text(verbatim: text) }

struct ContentView: View {
    @StateObject private var model = Model()
    @State private var confirmDelete = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            verbatim("Spike — nessuna posta vera. \(model.keyKind)").font(.caption).foregroundStyle(.secondary)
            verbatim(model.status).font(.headline)
            if let item = model.pending {
                if let shown = item.screen { request(shown) } else {
                    verbatim(item.problem ?? "Richiesta non leggibile").foregroundStyle(.red)
                }
                HStack {
                    // Nessun tasto predefinito: Invio non approva.
                    Button("Approva con Touch ID") { model.approve() }.disabled(item.screen == nil)
                    Button("Rifiuta") { model.deny() }
                }
            }
            Spacer(minLength: 0)
            DisclosureGroup("Chiave e registrazione") {
                VStack(alignment: .leading, spacing: 6) {
                    verbatim("Impronta: \(model.fingerprintText)").font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    HStack {
                        Button("Copia comando di registrazione") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(model.registerCommand, forType: .string)
                        }
                        Button("Prova la chiave") { model.testKey() }
                        Button("Elimina le chiavi") { confirmDelete = true }
                    }
                }
            }
        }
        .padding(20)
        .frame(minWidth: 680, minHeight: 720)
        .task { await model.start() }
        .confirmationDialog("Eliminare le chiavi?", isPresented: $confirmDelete) {
            Button("Elimina", role: .destructive) { model.deleteKeys() }
        }
    }

    @ViewBuilder private func request(_ shown: Screen) -> some View {
        verbatim(shown.operation).font(.title.bold())
        verbatim("Chiesta dal bot: \(shown.requester)").font(.title3.bold())
        // Campi fissi: stanno sopra il corpo e il corpo non può spostarli.
        let list = VStack(alignment: .leading, spacing: 4) {
            ForEach(shown.fields, id: \.label) { field in
                HStack(alignment: .top) {
                    verbatim(field.label).bold().frame(width: 100, alignment: .leading)
                    verbatim(field.values.isEmpty ? "—" : field.values.joined(separator: "\n"))
                        .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
            }
        }.frame(maxWidth: .infinity, alignment: .leading)
        let lines = shown.fields.reduce(0) { $0 + max(1, $1.values.count) }
        if lines > 12 {
            verbatim("⚠️ Elenco lungo: scorri per vedere tutti i destinatari.").foregroundStyle(.orange)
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

@main
struct SpikeApp: App {
    var body: some Scene { Window("Mail Gateway — spike", id: "main") { ContentView() } }
}
