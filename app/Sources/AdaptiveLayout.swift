import SwiftUI

/// Contenitore scorrevole verticale condiviso per le schede dell'app.
struct AdaptiveScrollContainer<Content: View>: View {
    private let spacing: CGFloat
    private let content: Content

    init(spacing: CGFloat = 10, @ViewBuilder content: () -> Content) {
        self.spacing = spacing
        self.content = content()
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: spacing) {
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
        }
    }
}

/// Riga etichetta/contenuto che scala la larghezza dell'etichetta e impila in verticale quando lo spazio manca.
struct AdaptiveLabeledRow<Label: View, Content: View>: View {
    @ScaledMetric private var labelWidth: CGFloat
    @ScaledMetric private var minContentWidth: CGFloat
    private let hasMinContentWidth: Bool
    private let alignment: VerticalAlignment
    private let spacing: CGFloat
    private let stackedSpacing: CGFloat
    private let label: Label
    private let content: Content

    init(
        labelWidth: CGFloat,
        relativeTo textStyle: Font.TextStyle = .body,
        alignment: VerticalAlignment = .center,
        spacing: CGFloat = 8,
        stackedSpacing: CGFloat = 4,
        minContentWidth: CGFloat? = nil,
        @ViewBuilder label: () -> Label,
        @ViewBuilder content: () -> Content
    ) {
        self._labelWidth = ScaledMetric(wrappedValue: labelWidth, relativeTo: textStyle)
        self._minContentWidth = ScaledMetric(wrappedValue: minContentWidth ?? 0, relativeTo: textStyle)
        self.hasMinContentWidth = minContentWidth != nil
        self.alignment = alignment
        self.spacing = spacing
        self.stackedSpacing = stackedSpacing
        self.label = label()
        self.content = content()
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: alignment, spacing: spacing) {
                label
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(width: labelWidth, alignment: .leading)
                if hasMinContentWidth {
                    content
                        .frame(idealWidth: minContentWidth, maxWidth: .infinity, alignment: .leading)
                } else {
                    content
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VStack(alignment: .leading, spacing: stackedSpacing) {
                label
                    .fixedSize(horizontal: false, vertical: true)
                content
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// Riga di azioni che si dispone in orizzontale quando c'è spazio e si impila in verticale quando il testo cresce.
struct AdaptiveActionRow<Content: View>: View {
    private let spacing: CGFloat
    private let content: Content

    init(spacing: CGFloat = 8, @ViewBuilder content: () -> Content) {
        self.spacing = spacing
        self.content = content()
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: spacing) {
                content
            }
            VStack(alignment: .leading, spacing: spacing) {
                content
            }
        }
    }
}

/// Riga con contenuto principale a larghezza variabile e controlli finali che impila in verticale quando lo spazio manca.
struct AdaptiveTrailingRow<Primary: View, Trailing: View>: View {
    private let alignment: VerticalAlignment
    private let spacing: CGFloat
    private let stackedSpacing: CGFloat
    private let primary: Primary
    private let trailing: Trailing

    init(
        alignment: VerticalAlignment = .center,
        spacing: CGFloat = 8,
        stackedSpacing: CGFloat = 6,
        @ViewBuilder primary: () -> Primary,
        @ViewBuilder trailing: () -> Trailing
    ) {
        self.alignment = alignment
        self.spacing = spacing
        self.stackedSpacing = stackedSpacing
        self.primary = primary()
        self.trailing = trailing()
    }

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: alignment, spacing: spacing) {
                primary
                Spacer(minLength: 0)
                trailing
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            VStack(alignment: .leading, spacing: stackedSpacing) {
                primary
                    .frame(maxWidth: .infinity, alignment: .leading)
                trailing
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
