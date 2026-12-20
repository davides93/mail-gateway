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
func accountResultAnnouncement(_ results: [String]?, sanitized: Bool = false) -> String {
    guard let results else { return "" }
    let parts = results
        .map { (sanitized ? $0 : visible($0)).trimmingCharacters(in: .whitespacesAndNewlines) }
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
        // Il selettore mostra ciò che dice il servizio, mai ciò che si è appena cliccato.
        let picker = Picker(selection: selection) {
            ForEach(modes, id: \.0) { mode in
                verbatim(visible(mode.1)).tag(mode.0)
            }
        } label: {
            verbatim(accessibleLabel)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .disabled(disabled)
        .accessibilityLabel(Text(verbatim: accessibleLabel))
        .accessibilityHint(Text(verbatim: locked ? "Bloccato dalla configurazione di sistema" : ""))

        AdaptiveLabeledRow(labelWidth: 180) {
            verbatim(visible(label))
                .accessibilityHidden(true)
        } content: {
            if locked {
                AdaptiveActionRow {
                    picker
                    verbatim("bloccato dalla configurazione di sistema")
                        .font(.caption)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityHidden(true)
                }
            } else {
                picker
            }
        }
    }
}

/// Riga casella in «Caselle» con azioni di ripristino e pulsante «Scollega» dotato di etichetta univoca per VoiceOver.
struct AccountRow: View {
    let account: AccountItem
    let busy: Bool
    var statusColor: Color = .secondary
    var isUpdatingPEC: Bool = false
    var reconnectPassword: Binding<String>? = nil
    let onReconnect: (String, String, String, String?) -> Void
    var onTogglePECUpdate: ((String) -> Void)? = nil
    var onSavePECPassword: ((String, String, String, String, String) -> Void)? = nil
    let onDisconnect: (AccountItem) -> Void

    private var oauthProvider: String? {
        switch account.type {
        case "gmail": return "google"
        case "outlook": return "microsoft"
        default: return nil
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                verbatim(account.detailsSummary).textSelection(.enabled)
                verbatim(account.displayStatus)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(statusColor)
                    .textSelection(.enabled)
                Spacer()
                if account.managed {
                    if let provider = oauthProvider,
                       let name = account.name, !name.isEmpty,
                       let address = account.address, !address.isEmpty {
                        Button("Ricollega (Touch ID)") {
                            onReconnect(provider, name, address, account.tenant)
                        }
                        .accessibilityLabel(Text(verbatim: account.reconnectAccessibilityLabel))
                        .disabled(busy)
                    } else if account.type == "pec",
                              let name = account.name, !name.isEmpty,
                              !(account.address ?? "").isEmpty,
                              !(account.host ?? "").isEmpty,
                              !(account.draftsFolder ?? "").isEmpty,
                              let onTogglePECUpdate {
                        Button(isUpdatingPEC ? "Annulla" : "Aggiorna password") {
                            onTogglePECUpdate(name)
                        }
                        .accessibilityLabel(Text(verbatim: isUpdatingPEC
                            ? account.cancelPECAccessibilityLabel
                            : account.updatePECAccessibilityLabel))
                        .disabled(busy)
                    }
                    Button("Scollega") { onDisconnect(account) }
                        .accessibilityLabel(Text(verbatim: account.disconnectAccessibilityLabel))
                        .disabled(busy)
                }
            }
            if account.managed,
               account.type == "pec",
               isUpdatingPEC,
               let name = account.name, !name.isEmpty,
               let address = account.address, !address.isEmpty,
               let pecHost = account.host, !pecHost.isEmpty,
               let pecFolder = account.draftsFolder, !pecFolder.isEmpty,
               let passwordBinding = reconnectPassword,
               let onSavePECPassword {
                HStack {
                    verbatim("\(account.displayHost) · \(account.displayDraftsFolder)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    SecureField("Nuova password PEC", text: passwordBinding)
                    Button("Salva password (Touch ID)") {
                        onSavePECPassword(name, address, pecHost, pecFolder, passwordBinding.wrappedValue)
                    }
                    .accessibilityLabel(Text(verbatim: account.savePECAccessibilityLabel))
                    .disabled(busy || passwordBinding.wrappedValue.isEmpty)
                }
                .padding(.leading, 8)
            }
        }
    }
}
