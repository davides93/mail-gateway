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

    func reset() {
        lastAnnouncement = nil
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

/// Legenda visibile per i campi obbligatori nei moduli di configurazione.
let requiredFieldsLegend = "I campi contrassegnati con * sono obbligatori."
/// Suggerimento persistente per il formato del nome breve delle caselle.
let shortNameFormatHint = "Lettere minuscole a-z, cifre 0-9, _ o -, max 20 caratteri"
/// Suggerimento persistente per il formato del tenant Entra ID personalizzato.
let microsoftTenantFormatHint = "ID tenant Entra ID (UUID) o dominio verificato, es. contoso.onmicrosoft.com"

/// Testo visivo dell'etichetta di un campo modulo, con asterisco se obbligatorio.
func labeledInputDisplayLabel(_ label: String, isRequired: Bool) -> String {
    let cleaned = visible(label).trimmingCharacters(in: .whitespacesAndNewlines)
    return isRequired ? "\(cleaned) *" : cleaned
}

/// Etichetta accessibile di un campo modulo, esponendo lo stato obbligatorio a VoiceOver (WCAG 3.3.2).
func labeledInputAccessibilityLabel(_ label: String, isRequired: Bool) -> String {
    let cleaned = visible(label).trimmingCharacters(in: .whitespacesAndNewlines)
    return isRequired ? "\(cleaned), obbligatorio" : cleaned
}

/// Messaggio di errore inline normalizzato e con prefisso testuale (WCAG 3.3.1).
func labeledInputErrorMessage(_ error: String?) -> String? {
    guard let error else { return nil }
    let cleaned = visible(error).trimmingCharacters(in: .whitespacesAndNewlines)
    guard !cleaned.isEmpty else { return nil }
    if cleaned.hasPrefix("Errore:") {
        return cleaned
    }
    return "Errore: \(cleaned)"
}

/// Suggerimento accessibile combinato (errore inline + istruzioni persistenti di formato).
func labeledInputAccessibilityHint(hint: String?, error: String?) -> String {
    var parts: [String] = []
    if let formattedError = labeledInputErrorMessage(error) {
        parts.append(formattedError)
    }
    if let hint {
        let cleanedHint = visible(hint).trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanedHint.isEmpty {
            parts.append(cleanedHint)
        }
    }
    return parts.joined(separator: " ")
}

/// Riga di input con etichetta, indicatore di campo obbligatorio, istruzioni persistenti ed errore inline.
struct LabeledInputRow<Content: View>: View {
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

    private var accessibleLabel: String {
        labeledInputAccessibilityLabel(label, isRequired: isRequired)
    }

    private var accessibleHint: String {
        labeledInputAccessibilityHint(hint: hint, error: error)
    }

    private var normalizedHint: String? {
        guard let hint else { return nil }
        let cleaned = visible(hint).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    private var formattedError: String? {
        labeledInputErrorMessage(error)
    }

    var body: some View {
        LabeledContent {
            VStack(alignment: .leading, spacing: 2) {
                content()
                    .accessibilityLabel(Text(verbatim: accessibleLabel))
                    .accessibilityHint(Text(verbatim: accessibleHint))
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
        } label: {
            verbatim(labeledInputDisplayLabel(label, isRequired: isRequired))
                .frame(width: 180, alignment: .leading)
                .accessibilityHidden(true)
        }
    }
}

/// Identificatore dei tre moduli di configurazione nella scheda «Caselle».
enum AccountFormID: String, Hashable, Sendable {
    case provider
    case oauth
    case pec

    var orderedFields: [String] {
        switch self {
        case .provider: return ["client_id", "client_secret", "replace"]
        case .oauth: return ["name", "address", "tenant"]
        case .pec: return ["name", "address", "host", "drafts_folder", "password"]
        }
    }
}

/// Target di focus tastiera per i campi dei moduli in «Caselle».
enum AccountFieldFocus: Hashable, Sendable {
    case providerClientID
    case providerClientSecret
    case providerReplace
    case oauthName
    case oauthAddress
    case oauthTenant
    case pecName
    case pecAddress
    case pecHost
    case pecDraftsFolder
    case pecPassword
}

/// Esito della validazione lato client di un modulo di configurazione.
struct FormValidationResult: Equatable, Sendable {
    let fieldErrors: [String: String]
    let firstInvalidField: String?

    var isValid: Bool { fieldErrors.isEmpty }
}

func accountFieldFocus(form: AccountFormID, field: String?) -> AccountFieldFocus? {
    guard let field else { return nil }
    switch (form, field) {
    case (.provider, "client_id"): return .providerClientID
    case (.provider, "client_secret"): return .providerClientSecret
    case (.provider, "replace"): return .providerReplace
    case (.oauth, "name"): return .oauthName
    case (.oauth, "address"): return .oauthAddress
    case (.oauth, "tenant"): return .oauthTenant
    case (.pec, "name"): return .pecName
    case (.pec, "address"): return .pecAddress
    case (.pec, "host"): return .pecHost
    case (.pec, "drafts_folder"): return .pecDraftsFolder
    case (.pec, "password"): return .pecPassword
    default: return nil
    }
}

func firstInvalidField(for form: AccountFormID, in fieldErrors: [String: String]) -> String? {
    form.orderedFields.first { key in
        guard let value = fieldErrors[key] else { return false }
        return !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    } ?? fieldErrors.keys.sorted().first { key in
        !(fieldErrors[key]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
    }
}

/// Riepilogo conciso per VoiceOver quando un modulo presenta errori di validazione.
func formValidationAnnouncement(form: AccountFormID, fieldErrors: [String: String]) -> String {
    let ordered = form.orderedFields.compactMap { key -> String? in
        guard let raw = fieldErrors[key] else { return nil }
        let cleaned = visible(raw).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }
    let extra = fieldErrors.keys.sorted()
        .filter { !form.orderedFields.contains($0) }
        .compactMap { key -> String? in
            guard let raw = fieldErrors[key] else { return nil }
            let cleaned = visible(raw).trimmingCharacters(in: .whitespacesAndNewlines)
            return cleaned.isEmpty ? nil : cleaned
        }
    let all = ordered + extra
    guard let first = all.first else { return "" }
    if all.count == 1 {
        return "Errore nel modulo: \(first)"
    }
    return "Ci sono \(all.count) campi da correggere. Primo errore: \(first)"
}

private let shortNamePattern = "^[a-z0-9_-]{1,20}$"
private let emailAddressPattern = "^[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]{2,24}$"
private let secretValuePattern = "^[\\x21-\\x7E]{1,512}$"

private func matchesPattern(_ value: String, pattern: String) -> Bool {
    value.range(of: pattern, options: .regularExpression) != nil
}

private func isPrintablePassword(_ password: String) -> Bool {
    guard !password.isEmpty, password.count <= 512 else { return false }
    return password.unicodeScalars.allSatisfy { scalar in
        !CharacterSet.controlCharacters.contains(scalar)
            && scalar.properties.generalCategory != .lineSeparator
            && scalar.properties.generalCategory != .paragraphSeparator
    }
}

/// Validazione lato client per il salvataggio delle credenziali app OAuth (mai valori segreti nei messaggi).
func validateProviderForm(
    clientID: String,
    clientSecret: String,
    needsSecret: Bool,
    configured: Bool,
    replace: Bool
) -> FormValidationResult {
    var errors: [String: String] = [:]
    if clientID.isEmpty {
        errors["client_id"] = "Inserisci il Client ID dell'app."
    } else if !matchesPattern(clientID, pattern: secretValuePattern) {
        errors["client_id"] = "ID client non valido."
    }
    if needsSecret {
        if clientSecret.isEmpty {
            errors["client_secret"] = "Inserisci il Client secret dell'app."
        } else if !matchesPattern(clientSecret, pattern: secretValuePattern) {
            errors["client_secret"] = "Client secret non valido."
        }
    }
    if configured && !replace {
        errors["replace"] = "App già configurata: spunta «Sostituisci quella salvata»."
    }
    return FormValidationResult(
        fieldErrors: errors,
        firstInvalidField: firstInvalidField(for: .provider, in: errors)
    )
}

/// Validazione lato client per il collegamento di una casella OAuth (Gmail / Outlook).
func validateOAuthForm(
    provider: String,
    name: String,
    address: String,
    msTenantMode: String,
    msCustomTenant: String
) -> FormValidationResult {
    var errors: [String: String] = [:]
    if name.isEmpty {
        errors["name"] = "Inserisci un nome breve."
    } else if !matchesPattern(name, pattern: shortNamePattern) {
        errors["name"] = "Nome non valido (a-z 0-9 _ -, max 20)."
    }
    let cleanAddress = address.trimmingCharacters(in: .whitespacesAndNewlines)
    if cleanAddress.isEmpty {
        errors["address"] = "Inserisci l'indirizzo email."
    } else if !matchesPattern(cleanAddress, pattern: emailAddressPattern) {
        errors["address"] = "Indirizzo non valido."
    }
    if provider == "microsoft" && msTenantMode == "custom" {
        let cleanTenant = msCustomTenant.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanTenant.isEmpty {
            errors["tenant"] = "Inserisci il Tenant ID o il dominio Entra ID."
        }
    }
    return FormValidationResult(
        fieldErrors: errors,
        firstInvalidField: firstInvalidField(for: .oauth, in: errors)
    )
}

/// Validazione lato client per l'aggiunta di una casella PEC (mai password nei messaggi).
func validatePECForm(
    name: String,
    address: String,
    host: String,
    folder: String,
    password: String
) -> FormValidationResult {
    var errors: [String: String] = [:]
    if name.isEmpty {
        errors["name"] = "Inserisci un nome breve."
    } else if !matchesPattern(name, pattern: shortNamePattern) {
        errors["name"] = "Nome non valido (a-z 0-9 _ -, max 20)."
    }
    let cleanAddress = address.trimmingCharacters(in: .whitespacesAndNewlines)
    if cleanAddress.isEmpty {
        errors["address"] = "Inserisci l'indirizzo PEC."
    } else if !matchesPattern(cleanAddress, pattern: emailAddressPattern) {
        errors["address"] = "Indirizzo PEC non valido."
    }
    if host.isEmpty {
        errors["host"] = "Seleziona un server PEC."
    }
    if folder.isEmpty {
        errors["drafts_folder"] = "Seleziona la cartella bozze."
    }
    if password.isEmpty {
        errors["password"] = "Inserisci la password della casella."
    } else if !isPrintablePassword(password) {
        errors["password"] = "Password non valida."
    }
    return FormValidationResult(
        fieldErrors: errors,
        firstInvalidField: firstInvalidField(for: .pec, in: errors)
    )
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
