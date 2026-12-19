import SwiftUI

@main
struct MailGatewayApp: App {
    @StateObject private var model = Model()

    var body: some Scene {
        Window("Mail Gateway", id: "main") { ContentView(model: model) }
            .defaultSize(width: 760, height: 760)
    }
}
