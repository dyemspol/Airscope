import SwiftUI
import LocalAuthentication

@main
struct AirScopeApp: App {
    @StateObject private var engine = NetworkEngine()
    @AppStorage("airscope_theme") private var themeMode: String = "dark"
    @AppStorage("airscope_applock") private var appLockEnabled: Bool = false
    @State private var isUnlocked: Bool = false
    @State private var authError: String = ""

    var body: some Scene {
        WindowGroup {
            Group {
                if appLockEnabled && !isUnlocked {
                    LockScreenView(errorText: authError, onUnlock: authenticate)
                        .onAppear(perform: authenticate)
                } else {
                    ContentView()
                        .environmentObject(engine)
                }
            }
            .preferredColorScheme(resolvedColorScheme)
        }
    }

    private var resolvedColorScheme: ColorScheme? {
        switch themeMode {
        case "dark": return .dark
        case "light": return .light
        default: return nil
        }
    }

    private func authenticate() {
        let context = LAContext()
        var error: NSError?
        if context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            context.evaluatePolicy(
                .deviceOwnerAuthentication,
                localizedReason: "Unlock AirScope wireless telemetry"
            ) { success, err in
                DispatchQueue.main.async {
                    if success {
                        isUnlocked = true
                        authError = ""
                    } else {
                        authError = err?.localizedDescription ?? "Authentication failed."
                    }
                }
            }
        } else {
            isUnlocked = true
        }
    }
}

struct LockScreenView: View {
    let errorText: String
    let onUnlock: () -> Void

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 54))
                .foregroundStyle(Color(red: 0.08, green: 0.72, blue: 0.65))
            Text("AirScope Locked")
                .font(.title2.bold())
            Text("Authenticate with Face ID or Passcode to view real-time wireless telemetry.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            if !errorText.isEmpty {
                Text(errorText)
                    .font(.footnote)
                    .foregroundStyle(.red)
            }
            Button(action: onUnlock) {
                Label("Unlock AirScope", systemImage: "faceid")
                    .font(.headline)
                    .padding(.horizontal, 24)
                    .padding(.vertical, 12)
            }
            .buttonStyle(.borderedProminent)
            .tint(Color(red: 0.06, green: 0.46, blue: 0.43))
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
