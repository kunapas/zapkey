// ZapKeyApp.swift — entry point.

import SwiftUI

@main
struct ZapKeyApp: App {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            MainView()
                .environmentObject(model)
                .onChange(of: scenePhase, initial: true) { _, phase in
                    switch phase {
                    case .active: model.becameActive()
                    case .background: model.wentToBackground()
                    default: break   // .inactive also happens while Face ID is showing; keep going
                    }
                }
        }
    }
}
