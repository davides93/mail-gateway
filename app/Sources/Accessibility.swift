import AppKit
import SwiftUI

private func verbatim(_ text: String) -> Text { Text(verbatim: text) }

/// Etichetta accessibile per il selettore di modalità di uno strumento.
func toolPickerAccessibilityLabel(_ label: String) -> String {
    let sanitized = visible(label).trimmingCharacters(in: .whitespacesAndNewlines)
    return sanitized.isEmpty ? "Strumento" : sanitized
}

/// Etichetta accessibile univoca per il pulsante «Scollega» di una casella.
func disconnectButtonAccessibilityLabel(accountName: String?, address: String? = nil) -> String {
    if let accountName {
        let sanitized = visible(accountName).trimmingCharacters(in: .whitespacesAndNewlines)
        if !sanitized.isEmpty {
            return "Scollega \(sanitized)"
        }
    }
    if let address {
        let sanitized = visible(address).trimmingCharacters(in: .whitespacesAndNewlines)
        if !sanitized.isEmpty {
            return "Scollega \(sanitized)"
        }
    }
    return "Scollega"
}

/// Testo normalizzato e sanitizzato per l'ultimo esito delle operazioni sulle caselle.
func accountResultAnnouncement(_ results: [String]?) -> String {
    guard let results else { return "" }
    let parts = results
        .map { visible($0).trimmingCharacters(in: .whitespacesAndNewlines) }
        .filter { !$0.isEmpty }
    guard !parts.isEmpty else { return "" }
    return "Ultimo esito: " + parts.joined(separator: " ")
}

/// Invia annunci VoiceOver su macOS senza spostare il focus della tastiera.
@MainActor
final class VoiceOverAnnouncer {
    static let shared = VoiceOverAnnouncer()

    private var lastAnnouncement: String?
    private let poster: @MainActor (String, NSAccessibilityPriorityLevel) -> Void

    init(poster: (@MainActor (String, NSAccessibilityPriorityLevel) -> Void)? = nil) {
        self.poster = poster ?? Self.postToSystem
    }

    @discardableResult
    func announce(
        _ text: String,
        priority: NSAccessibilityPriorityLevel = .medium,
        sanitized: Bool = false
    ) -> Bool {
        let cleaned = (sanitized ? text : visible(text))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else {
            lastAnnouncement = nil
            return false
        }
        guard cleaned != lastAnnouncement else {
            return false
        }
        lastAnnouncement = cleaned
        poster(cleaned, priority)
        return true
    }

    func reset() {
        lastAnnouncement = nil
    }

    private static func postToSystem(_ text: String, priority: NSAccessibilityPriorityLevel) {
        guard let app = NSApp else { return }
        let element: Any
        if let window = app.mainWindow {
            element = window
        } else {
            element = app
        }
        NSAccessibility.post(
            element: element,
            notification: .announcementRequested,
            userInfo: [
                .announcement: text,
                .priority: priority.rawValue,
            ]
        )
    }
}

private struct AnnounceOnChangeModifier<Value: Equatable>: ViewModifier {
    let value: Value
    let priority: NSAccessibilityPriorityLevel
    let sanitized: Bool
    let message: (Value) -> String

    func body(content: Content) -> some View {
        content.onChange(of: value) { _, newValue in
            VoiceOverAnnouncer.shared.announce(
                message(newValue),
                priority: priority,
                sanitized: sanitized
            )
        }
    }
}

extension View {
    func announceOnChange<Value: Equatable>(
        of value: Value,
        priority: NSAccessibilityPriorityLevel = .medium,
        sanitized: Bool = false,
        message: @escaping (Value) -> String
    ) -> some View {
        modifier(AnnounceOnChangeModifier(
            value: value,
            priority: priority,
            sanitized: sanitized,
            message: message
        ))
    }
}

/// Riga strumento in «Strumenti» con etichetta e stato di blocco esposti a VoiceOver.
struct ToolModeRow: View {
    let label: String
    let modes: [(String, String)]
    let selection: Binding<String>
    let disabled: Bool
    let locked: Bool

    private var accessibleLabel: String {
        toolPickerAccessibilityLabel(label)
    }

    var body: some View {
        HStack {
            verbatim(visible(label))
                .frame(width: 180, alignment: .leading)
                .accessibilityHidden(true)
            // Il selettore mostra ciò che dice il servizio, mai ciò che si è appena cliccato.
            Picker(selection: selection) {
                ForEach(modes, id: \.0) { mode in
                    verbatim(visible(mode.1)).tag(mode.0)
                }
            } label: {
                verbatim(accessibleLabel)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 260)
            .disabled(disabled)
            .accessibilityLabel(Text(verbatim: accessibleLabel))
            .accessibilityHint(Text(verbatim: locked ? "Bloccato dalla configurazione di sistema" : ""))
            if locked {
                verbatim("bloccato dalla configurazione di sistema")
                    .font(.caption)
                    .accessibilityHidden(true)
            }
        }
    }
}

/// Riga casella in «Caselle» con azioni di ripristino e pulsante «Scollega» dotato di etichetta univoca per VoiceOver.
struct AccountRow: View {
    let account: [String: String]
    let busy: Bool
    var statusColor: Color = .secondary
    var isUpdatingPEC: Bool = false
    var reconnectPassword: Binding<String>? = nil
    let onReconnect: (String, String, String, String?) -> Void
    var onTogglePECUpdate: ((String) -> Void)? = nil
    var onSavePECPassword: ((String, String, String, String, String) -> Void)? = nil
    let onDisconnect: (String?) -> Void

    private var summaryText: String {
        let fields = ["name", "type", "address"]
            + (account["type"] == "outlook" && !(account["tenant"] ?? "").isEmpty ? ["tenant"] : [])
        return fields
            .map { visible(account[$0] ?? "—") }
            .joined(separator: " · ")
    }

    private var accountStatus: String {
        account["status"] ?? "—"
    }

    private var oauthProvider: String? {
        switch account["type"] {
        case "gmail": return "google"
        case "outlook": return "microsoft"
        default: return nil
        }
    }

    var body: some View {
        let accountName = account["name"] ?? ""
        let accountAddress = account["address"] ?? ""
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                verbatim(summaryText).textSelection(.enabled)
                verbatim(visible(accountStatus))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(statusColor)
                    .textSelection(.enabled)
                Spacer()
                if account["managed"] == "yes" {
                    if let provider = oauthProvider,
                       !accountName.isEmpty, !accountAddress.isEmpty {
                        Button("Ricollega (Touch ID)") {
                            onReconnect(provider, accountName, accountAddress, account["tenant"])
                        }
                        .accessibilityLabel(Text(verbatim: "Ricollega \(visible(accountName)) con Touch ID"))
                        .disabled(busy)
                    } else if account["type"] == "pec",
                              !accountName.isEmpty, !accountAddress.isEmpty,
                              let pecHost = account["host"], !pecHost.isEmpty,
                              let pecFolder = account["drafts_folder"], !pecFolder.isEmpty,
                              let onTogglePECUpdate {
                        Button(isUpdatingPEC ? "Annulla" : "Aggiorna password") {
                            onTogglePECUpdate(accountName)
                        }
                        .accessibilityLabel(Text(verbatim: isUpdatingPEC
                            ? "Annulla aggiornamento password \(visible(accountName))"
                            : "Aggiorna password \(visible(accountName))"))
                        .disabled(busy)
                    }
                    Button("Scollega") { onDisconnect(account["name"]) }
                        .accessibilityLabel(Text(verbatim: disconnectButtonAccessibilityLabel(
                            accountName: account["name"],
                            address: account["address"])))
                        .disabled(busy)
                }
            }
            if account["managed"] == "yes",
               account["type"] == "pec",
               isUpdatingPEC,
               let pecHost = account["host"], !pecHost.isEmpty,
               let pecFolder = account["drafts_folder"], !pecFolder.isEmpty,
               let passwordBinding = reconnectPassword,
               let onSavePECPassword {
                HStack {
                    verbatim("\(visible(pecHost)) · \(visible(pecFolder))")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    SecureField("Nuova password PEC", text: passwordBinding)
                    Button("Salva password (Touch ID)") {
                        onSavePECPassword(accountName, accountAddress, pecHost, pecFolder, passwordBinding.wrappedValue)
                    }
                    .accessibilityLabel(Text(verbatim: "Salva password \(visible(accountName)) con Touch ID"))
                    .disabled(busy || passwordBinding.wrappedValue.isEmpty)
                }
                .padding(.leading, 8)
            }
        }
    }
}
