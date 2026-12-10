import CryptoKit
import LocalAuthentication
import SwiftUI

struct Pending {
    let nonce: String, op: String, details: String, expires: Int
}

/// Rende visibili controlli, override bidirezionali e caratteri a larghezza zero.
func visible(_ text: String) -> String {
    text.unicodeScalars.map { scalar in
        let kind = scalar.properties.generalCategory
        if scalar == "\n" || !(kind == .control || kind == .format) { return String(scalar) }
        return "‹U+\(String(scalar.value, radix: 16, uppercase: true))›"
    }.joined()
}

final class Model: ObservableObject {
    @Published var status = "Premi «Nuova richiesta di prova»."
    @Published var log: [String] = []
    @Published var pending: Pending?
    private let service = DemoService()
    private var blob: Data?

    func prepare() {
        do {
            // Chiave effimera: il riferimento resta solo in memoria, la demo non salva nulla.
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(userPresence: true))
            blob = key.dataRepresentation
            service.onEvent = { [weak self] in self?.handle($0) }
            try service.start()
            try service.send(["cmd": "register", "pem": key.publicKey.pemRepresentation])
        } catch {
            status = "Preparazione fallita: \(error.localizedDescription)"
        }
    }

    func request() { try? service.send(["cmd": "request"]) }

    func approve() {
        guard let item = pending, let blob else { return }
        let message = approvalMessage(op: item.op, details: item.details, nonce: item.nonce, expires: item.expires)
        let context = LAContext()
        context.localizedReason = "approvare la bozza di prova mostrata nella finestra"
        status = "In attesa di Touch ID o password…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result = Result { try sign(message, blob: blob, context: context) }
            DispatchQueue.main.async {
                switch result {
                case .success(let signature):
                    try? self.service.send(["cmd": "approve", "nonce": item.nonce,
                                            "signature": signature.base64EncodedString()])
                case .failure(let error):
                    self.status = "Nessuna firma: \(error.localizedDescription)"
                }
            }
        }
    }

    func deny() {
        guard let item = pending else { return }
        try? service.send(["cmd": "deny", "nonce": item.nonce])
    }

    private func handle(_ event: [String: Any]) {
        switch event["event"] as? String {
        case "pending":
            guard let nonce = event["nonce"] as? String, let op = event["op"] as? String,
                  let details = event["details"] as? String, let expires = event["expires"] as? Int else { return }
            pending = Pending(nonce: nonce, op: op, details: details, expires: expires)
            status = "Richiesta in attesa."
            log = []
        case "approved":
            status = "✅ Firma valida"
            log.append("Il servizio ha verificato la firma.")
            try? service.send(["cmd": "replay"])
        case "executed":
            pending = nil
            log.append("Richiesta finta eseguita una volta (nessuna bozza reale).")
        case "request_failed":
            pending = nil
            status = "Richiesta chiusa: \(event["code"] as? String ?? "?")"
        case "rejected":
            log.append("Rifiutato dal servizio: \(event["code"] as? String ?? "?") (atteso se è il riuso della firma).")
        case "replay_accepted":
            status = "❌ ERRORE: la stessa firma è stata accettata due volte"
        default:
            break
        }
    }

    func stop() { service.stop() }
}

/// Mostra TUTTO ciò che la firma copre (contesto e parametri), campo per campo.
func summary(_ details: String) -> String {
    guard let root = try? JSONSerialization.jsonObject(with: Data(details.utf8)) as? [String: [String: Any]]
    else { return visible(details) }
    return ["context", "params"].flatMap { section in
        (root[section] ?? [:]).sorted { $0.key < $1.key }.map { key, value in
            let text = (value as? [String])?.joined(separator: ", ") ?? "\(value)"
            return visible("\(key): \(text)")
        }
    }.joined(separator: "\n")
}

struct ContentView: View {
    @StateObject private var model = Model()
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Demo approvazione — nessuna posta, nulla da installare").font(.headline)
            Text(model.status).font(.title2)
            if let item = model.pending {
                ScrollView { Text(summary(item.details)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                    .frame(height: 120).padding(8).border(.secondary)
                HStack {
                    Button("Approva con Touch ID o password") { model.approve() }.keyboardShortcut(.defaultAction)
                    Button("Rifiuta") { model.deny() }
                }
            }
            ForEach(model.log, id: \.self) { Text($0).foregroundStyle(.secondary) }
            Spacer()
            Button("Nuova richiesta di prova") { model.request() }.disabled(model.pending != nil)
        }
        .padding(20).frame(width: 520, height: 400)
        .onAppear { model.prepare() }
        .onDisappear { model.stop() }
    }
}

struct SpikeApp: App {
    var body: some Scene { Window("Mail Gateway — spike", id: "main") { ContentView() } }
}

/// `--smoke`: senza finestra e senza firma, controlla che il bundle avvii il servizio e riceva la richiesta.
@main
enum Entry {
    static func main() {
        guard CommandLine.arguments.contains("--smoke") else { SpikeApp.main(); return }
        let service = DemoService()
        service.onEvent = { event in
            print("smoke:", event["event"] ?? "?", event["op"] ?? "")
            service.stop()
            exit(event["event"] as? String == "pending" ? 0 : 1)
        }
        do { try service.start(); try service.send(["cmd": "request"]) } catch { print(error); exit(1) }
        DispatchQueue.main.asyncAfter(deadline: .now() + 20) { print("smoke: timeout"); service.stop(); exit(1) }
        dispatchMain()
    }
}
