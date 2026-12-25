import AppKit
import SwiftUI

private func verbatim(_ text: String) -> Text { Text(verbatim: text) }

/// Etichetta accessibile per il selettore di modalità di uno strumento.
func toolPickerAccessibilityLabel(_ label: String) -> String {
    let sanitized = visible(label).trimmingCharacters(in: .whitespacesAndNewlines)
    return sanitized.isEmpty ? "Strumento" : sanitized
}

private let reconnectButtonLabel = "Ricollega (Touch ID)"

/// Etichetta accessibile univoca per il pulsante «Ricollega (Touch ID)» di una casella.
func reconnectButtonAccessibilityLabel(accountName: String?, address: String? = nil) -> String {
    if let accountName {
        let sanitized = visible(accountName).trimmingCharacters(in: .whitespacesAndNewlines)
        if !sanitized.isEmpty {
            return "\(reconnectButtonLabel) \(sanitized)"
        }
    }
    if let address {
        let sanitized = visible(address).trimmingCharacters(in: .whitespacesAndNewlines)
        if !sanitized.isEmpty {
            return "\(reconnectButtonLabel) \(sanitized)"
        }
    }
    return reconnectButtonLabel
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

/// Formatta i valori di una riga di metadati sanitizzandoli se necessario (vuoto → «—»).
func metadataFieldRowValueText(_ values: [String], sanitized: Bool = false) -> String {
    guard !values.isEmpty else { return "—" }
    let items = sanitized ? values : values.map { visible($0) }
    return items.joined(separator: "\n")
}

/// Intestazione semantica esposta al rotore Intestazioni di VoiceOver.
struct SectionHeading: View {
    let text: String
    let level: AccessibilityHeadingLevel
    let font: Font
    let sanitized: Bool

    init(
        _ text: String,
        level: AccessibilityHeadingLevel = .h1,
        font: Font = .headline,
        sanitized: Bool = false
    ) {
        self.text = text
        self.level = level
        self.font = font
        self.sanitized = sanitized
    }

    var body: some View {
        verbatim(sanitized ? text : visible(text))
            .font(font)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityAddTraits(.isHeader)
            .accessibilityHeading(level)
    }
}

/// Riga di metadati di sola lettura (etichetta in grassetto + valore selezionabile) esposta come unico elemento VoiceOver.
struct MetadataFieldRow: View {
    let label: String
    let values: [String]
    let labelWidth: CGFloat
    let minContentWidth: CGFloat?
    let sanitized: Bool

    init(
        label: String,
        values: [String],
        labelWidth: CGFloat = 130,
        minContentWidth: CGFloat? = 240,
        sanitized: Bool = false
    ) {
        self.label = label
        self.values = values
        self.labelWidth = labelWidth
        self.minContentWidth = minContentWidth
        self.sanitized = sanitized
    }

    init(
        label: String,
        value: String,
        labelWidth: CGFloat = 130,
        minContentWidth: CGFloat? = 240,
        sanitized: Bool = false
    ) {
        self.init(
            label: label,
            values: value.isEmpty ? [] : [value],
            labelWidth: labelWidth,
            minContentWidth: minContentWidth,
            sanitized: sanitized
        )
    }

    private var renderedLabel: String {
        sanitized ? label : visible(label)
    }

    private var renderedValue: String {
        metadataFieldRowValueText(values, sanitized: sanitized)
    }

    var body: some View {
        AdaptiveLabeledRow(labelWidth: labelWidth, alignment: .top, minContentWidth: minContentWidth) {
            verbatim(renderedLabel).bold()
        } content: {
            verbatim(renderedValue)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

/// Indicatore di stato con punto colorato decorativo nascosto a VoiceOver e testo visibile.
struct StatusDot: View {
    let color: Color
    let label: String
    let font: Font
    let sanitized: Bool
    @ScaledMetric private var dotSize: CGFloat

    init(
        color: Color,
        label: String,
        size: CGFloat = 9,
        relativeTo textStyle: Font.TextStyle = .subheadline,
        font: Font = .subheadline.weight(.medium),
        sanitized: Bool = false
    ) {
        self.color = color
        self.label = label
        self.font = font
        self.sanitized = sanitized
        self._dotSize = ScaledMetric(wrappedValue: size, relativeTo: textStyle)
    }

    var body: some View {
        HStack(spacing: 8) {
            Circle()
                .fill(color)
                .frame(width: dotSize, height: dotSize)
                .accessibilityHidden(true)
            verbatim(sanitized ? label : visible(label))
                .font(font)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Selettore segmentato con etichetta visiva nascosta ma nome accessibile sempre esposto a VoiceOver.
struct AccessibleSegmentedPicker<SelectionValue: Hashable, Content: View>: View {
    let label: String
    @Binding var selection: SelectionValue
    let sanitized: Bool
    let content: Content

    init(
        _ label: String,
        selection: Binding<SelectionValue>,
        sanitized: Bool = false,
        @ViewBuilder content: () -> Content
    ) {
        self.label = label
        self._selection = selection
        self.sanitized = sanitized
        self.content = content()
    }

    private var accessibleLabel: String {
        sanitized ? label : visible(label)
    }

    var body: some View {
        Picker(selection: $selection) {
            content
        } label: {
            verbatim(accessibleLabel)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
        .accessibilityLabel(Text(verbatim: accessibleLabel))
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
        let picker = AccessibleSegmentedPicker(accessibleLabel, selection: selection, sanitized: true) {
            ForEach(modes, id: \.0) { mode in
                verbatim(visible(mode.1)).tag(mode.0)
            }
        }
        .disabled(disabled)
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
                        Button(reconnectButtonLabel) {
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
