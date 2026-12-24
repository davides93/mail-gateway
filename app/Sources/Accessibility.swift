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

/// Riga casella in «Caselle» con pulsante «Scollega» dotato di etichetta univoca per VoiceOver.
struct AccountRow: View {
    let account: AccountItem
    let busy: Bool
    let onReconnect: (String, String, String, String?) -> Void
    let onDisconnect: (AccountItem) -> Void

    private var oauthProvider: String? {
        switch account.type {
        case "gmail": return "google"
        case "outlook": return "microsoft"
        default: return nil
        }
    }

    var body: some View {
        HStack {
            verbatim(account.summary).textSelection(.enabled)
            Spacer()
            if account.managed {
                if account.status == "needs_reauth",
                   let provider = oauthProvider,
                   let name = account.name, !name.isEmpty,
                   let address = account.address, !address.isEmpty {
                    Button(reconnectButtonLabel) {
                        onReconnect(provider, name, address, account.tenant)
                    }
                    .accessibilityLabel(Text(verbatim: account.reconnectAccessibilityLabel))
                    .disabled(busy)
                }
                Button("Scollega") { onDisconnect(account) }
                    .accessibilityLabel(Text(verbatim: account.disconnectAccessibilityLabel))
                    .disabled(busy)
            }
        }
    }
}

/// Soglia di preavviso in secondi prima della scadenza di un accesso OAuth (WCAG 2.2 SC 2.2.1).
let oauthWarningThresholdSeconds = 60

func oauthRemainingSeconds(expiresEpoch: Int, now: Date = Date()) -> Int {
    max(0, Int(ceil(TimeInterval(expiresEpoch) - now.timeIntervalSince1970)))
}

func oauthCountdownText(remainingSeconds: Int) -> String {
    let clamped = max(0, remainingSeconds)
    return String(format: "%d:%02d", clamped / 60, clamped % 60)
}

func oauthProviderLabel(_ provider: String) -> String {
    switch provider {
    case "google": return "Google"
    case "microsoft": return "Microsoft"
    default: return provider
    }
}

/// Testo dell'annuncio VoiceOver per l'avviso di scadenza imminente di un accesso OAuth.
func oauthExpiryWarningAnnouncement(flow: OAuthFlowStatus, remainingSeconds: Int) -> String {
    let target = flow.name.isEmpty ? flow.address : flow.name
    let clamped = max(0, remainingSeconds)
    if flow.extensionsRemaining > 0 {
        return "Attenzione: l'accesso OAuth per \(target) scade tra \(clamped) secondi. "
            + "Usa Estendi (5 min) per aggiungere 5 minuti (estensioni rimaste: \(flow.extensionsRemaining))."
    }
    return "Attenzione: l'accesso OAuth per \(target) scade tra \(clamped) secondi. "
        + "Nessuna ulteriore estensione disponibile."
}

/// Banner riutilizzabile per gli accessi OAuth in sospeso, con conto alla rovescia, avviso e pulsante di estensione.
struct OAuthFlowBanner: View {
    let flows: [OAuthFlowStatus]
    let now: Date
    let busy: Bool
    let expiredMessage: String
    let onExtend: (String) -> Void
    @State private var announcedCycles: Set<String> = []

    var body: some View {
        if !flows.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(flows) { flow in
                    flowCard(flow)
                }
            }
        } else if !expiredMessage.isEmpty {
            GroupBox("Accesso OAuth scaduto") {
                VStack(alignment: .leading, spacing: 4) {
                    verbatim(expiredMessage)
                        .foregroundStyle(StatusColor.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(6)
            }
            .onAppear {
                VoiceOverAnnouncer.shared.announce(expiredMessage, priority: .high)
            }
            .onChange(of: expiredMessage) { _, updated in
                if !updated.isEmpty {
                    VoiceOverAnnouncer.shared.announce(updated, priority: .high)
                }
            }
        }
    }

    @ViewBuilder
    private func flowCard(_ flow: OAuthFlowStatus) -> some View {
        let remaining = oauthRemainingSeconds(expiresEpoch: flow.expiresEpoch, now: now)
        let warningActive = (1...oauthWarningThresholdSeconds).contains(remaining)
        let cycleKey = "\(flow.flowID):\(flow.expiresEpoch)"
        let target = flow.name.isEmpty ? flow.address : "\(flow.name) (\(flow.address))"
        let extendLabel = flow.name.isEmpty ? "Estendi (5 min)" : "Estendi (5 min) per \(flow.name)"

        GroupBox("Accesso nel browser in corso") {
            VStack(alignment: .leading, spacing: 6) {
                verbatim("\(oauthProviderLabel(flow.provider)) · \(target) · tempo rimasto: \(oauthCountdownText(remainingSeconds: remaining))")
                    .fixedSize(horizontal: false, vertical: true)
                if warningActive {
                    let suffix = flow.extensionsRemaining > 0
                        ? "Usa «Estendi (5 min)» per aggiungere altri 5 minuti (estensioni rimaste: \(flow.extensionsRemaining))."
                        : "Nessuna ulteriore estensione disponibile."
                    verbatim("⚠️ L'accesso OAuth scade tra \(remaining) s. \(suffix)")
                        .foregroundStyle(StatusColor.warning)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    verbatim("Completa il login nel browser. Estensioni rimaste: \(flow.extensionsRemaining).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                AdaptiveActionRow {
                    Button("Estendi (5 min)") {
                        onExtend(flow.flowID)
                    }
                    .accessibilityLabel(Text(verbatim: extendLabel))
                    .accessibilityHint(Text(verbatim: flow.extensionsRemaining > 0
                        ? "Aggiunge 5 minuti all'accesso OAuth in corso"
                        : "Limite massimo di estensioni raggiunto"))
                    .disabled(busy || flow.extensionsRemaining <= 0)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(6)
        }
        .overlay(
            RoundedRectangle(cornerRadius: 6)
                .stroke(warningActive ? StatusColor.warning : Color.clear, lineWidth: warningActive ? 1.5 : 0)
        )
        .onAppear {
            announceWarningIfNeeded(flow: flow, warningActive: warningActive, remaining: remaining, cycleKey: cycleKey)
        }
        .onChange(of: warningActive) { _, active in
            announceWarningIfNeeded(flow: flow, warningActive: active, remaining: remaining, cycleKey: cycleKey)
        }
        .onChange(of: cycleKey) { _, key in
            announceWarningIfNeeded(flow: flow, warningActive: warningActive, remaining: remaining, cycleKey: key)
        }
    }

    private func announceWarningIfNeeded(flow: OAuthFlowStatus, warningActive: Bool, remaining: Int, cycleKey: String) {
        guard warningActive, announcedCycles.insert(cycleKey).inserted else { return }
        VoiceOverAnnouncer.shared.announce(
            oauthExpiryWarningAnnouncement(flow: flow, remainingSeconds: remaining),
            priority: .high,
            sanitized: true
        )
    }
}

