import AppKit
import SwiftUI

private func verbatim(_ text: String) -> Text { Text(verbatim: text) }

/// Etichetta accessibile per il selettore di modalità di uno strumento.
func toolPickerAccessibilityLabel(_ label: String) -> String {
    let sanitized = visible(label).trimmingCharacters(in: .whitespacesAndNewlines)
    return sanitized.isEmpty ? "Strumento" : sanitized
}

/// Etichetta accessibile per un contenitore scorrevole navigabile da tastiera.
func scrollContainerAccessibilityLabel(_ label: String) -> String {
    let sanitized = visible(label).trimmingCharacters(in: .whitespacesAndNewlines)
    return sanitized.isEmpty ? "Area scorrevole" : sanitized
}

private enum VerticalScrollAction {
    case lineUp
    case lineDown
    case pageUp
    case pageDown
    case top
    case bottom
}

@MainActor
private final class ScrollViewReference {
    weak var scrollView: NSScrollView?
}

private final class ScrollViewLocatorView: NSView {
    var onResolve: ((NSScrollView?) -> Void)?

    override func viewDidMoveToSuperview() {
        super.viewDidMoveToSuperview()
        onResolve?(enclosingScrollView)
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        onResolve?(enclosingScrollView)
    }
}

private struct ScrollViewLocator: NSViewRepresentable {
    let reference: ScrollViewReference

    func makeNSView(context: Context) -> ScrollViewLocatorView {
        let view = ScrollViewLocatorView(frame: .zero)
        view.onResolve = { [weak reference] scrollView in
            if let scrollView {
                reference?.scrollView = scrollView
            }
        }
        return view
    }

    func updateNSView(_ nsView: ScrollViewLocatorView, context: Context) {
        if let scrollView = nsView.enclosingScrollView {
            reference.scrollView = scrollView
        }
    }
}

/// Contenitore scorrevole verticale focalizzabile da tastiera con supporto a frecce, Pagina Su/Giù, Inizio/Fine e Spazio.
struct KeyboardScrollView<Content: View>: View {
    private let label: String
    private let content: Content
    @State private var scrollViewRef = ScrollViewReference()

    init(label: String, @ViewBuilder content: () -> Content) {
        self.label = scrollContainerAccessibilityLabel(label)
        self.content = content()
    }

    var body: some View {
        ScrollView(.vertical) {
            content
                .background(
                    ScrollViewLocator(reference: scrollViewRef)
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                )
        }
        .focusable()
        .focusEffectDisabled(false)
        .onKeyPress { press in
            handleKeyPress(press)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(Text(verbatim: label))
    }

    private func handleKeyPress(_ press: KeyPress) -> KeyPress.Result {
        if press.key == .return || press.key == .tab {
            return .ignored
        }
        guard press.modifiers.intersection([.command, .control, .option]).isEmpty else {
            return .ignored
        }
        let action: VerticalScrollAction
        switch press.key {
        case .upArrow where !press.modifiers.contains(.shift):
            action = .lineUp
        case .downArrow where !press.modifiers.contains(.shift):
            action = .lineDown
        case .pageUp:
            action = .pageUp
        case .pageDown:
            action = .pageDown
        case .home:
            action = .top
        case .end:
            action = .bottom
        case .space:
            action = press.modifiers.contains(.shift) ? .pageUp : .pageDown
        default:
            return .ignored
        }
        scroll(action)
        return .handled
    }

    private func scroll(_ action: VerticalScrollAction) {
        guard let scrollView = scrollViewRef.scrollView,
              let documentView = scrollView.documentView else { return }
        let clipView = scrollView.contentView
        let visibleHeight = clipView.bounds.height
        let docRect = documentView.frame
        let minY = docRect.minY
        let maxY = max(minY, docRect.maxY - visibleHeight)
        guard maxY > minY else { return }

        let lineStep = max(scrollView.verticalLineScroll, 24)
        let pageStep = max(visibleHeight - max(scrollView.verticalPageScroll, lineStep), lineStep)
        let currentY = clipView.bounds.origin.y
        let flipped = documentView.isFlipped

        let targetY: CGFloat
        switch action {
        case .lineUp:
            targetY = flipped ? max(minY, currentY - lineStep) : min(maxY, currentY + lineStep)
        case .lineDown:
            targetY = flipped ? min(maxY, currentY + lineStep) : max(minY, currentY - lineStep)
        case .pageUp:
            targetY = flipped ? max(minY, currentY - pageStep) : min(maxY, currentY + pageStep)
        case .pageDown:
            targetY = flipped ? min(maxY, currentY + pageStep) : max(minY, currentY - pageStep)
        case .top:
            targetY = flipped ? minY : maxY
        case .bottom:
            targetY = flipped ? maxY : minY
        }

        let proposed = NSRect(origin: NSPoint(x: clipView.bounds.origin.x, y: targetY), size: clipView.bounds.size)
        let constrained = clipView.constrainBoundsRect(proposed)
        clipView.scroll(to: constrained.origin)
        scrollView.reflectScrolledClipView(clipView)
    }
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
                    Button("Ricollega (Touch ID)") {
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
