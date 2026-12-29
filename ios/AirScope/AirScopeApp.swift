import SwiftUI

@main
struct AirScopeApp: App {
    @StateObject private var engine = NetworkEngine()
    @AppStorage("privacyMask") private var privacyMask = false
    @AppStorage("requireFaceID") private var requireFaceID = false
    @State private var isUnlocked = false

    var body: some Scene {
        WindowGroup {
            Group {
                if requireFaceID && !isUnlocked {
                    LockScreenView {
                        isUnlocked = true
                    }
                } else {
                    TabView {
                        DashboardView(engine: engine, privacyMask: $privacyMask)
                            .tabItem {
                                Label("Dashboard", systemImage: "wifi")
                            }

                        LANScannerView(engine: engine)
                            .tabItem {
                                Label("LAN Scan", systemImage: "network")
                            }

                        PingMonitorView(engine: engine)
                            .tabItem {
                                Label("Live Ping", systemImage: "waveform.path.ecg")
                            }

                        SecurityView(privacyMask: $privacyMask, requireFaceID: $requireFaceID)
                            .tabItem {
                                Label("Security", systemImage: "lock.shield")
                            }
                    }
                    .tint(AirScopeTheme.accentBright)
                }
            }
            .onAppear {
                if !requireFaceID {
                    isUnlocked = true
                }
            }
        }
    }
}
