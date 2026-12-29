import SwiftUI
import LocalAuthentication

// MARK: - AirScope Theme Constants (CERN-Guided Emerald-Teal Palette)

enum AirScopeTheme {
    static let accent = Color(red: 0.059, green: 0.463, blue: 0.431)       // #0F766E
    static let accentBright = Color(red: 0.078, green: 0.722, blue: 0.651) // #14B8A6
    static let good = Color(red: 0.133, green: 0.773, blue: 0.369)         // #22C55E
    static let warn = Color(red: 0.961, green: 0.620, blue: 0.043)         // #F59E0B
    static let danger = Color(red: 0.937, green: 0.267, blue: 0.267)       // #EF4444
}

// MARK: - 1. Dashboard View

struct DashboardView: View {
    @ObservedObject var engine: NetworkEngine
    @Binding var privacyMask: Bool

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    // Hero Connected Wi-Fi Card
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Image(systemName: engine.snapshot.isConnectedWiFi ? "wifi" : "wifi.slash")
                                .font(.title2.bold())
                                .foregroundStyle(engine.snapshot.isConnectedWiFi ? AirScopeTheme.accentBright : AirScopeTheme.warn)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Connected Network")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                Text(displaySSID)
                                    .font(.title3.bold())
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text(engine.snapshot.connectionType)
                                .font(.caption.bold())
                                .padding(.horizontal, 10)
                                .padding(.vertical, 4)
                                .background(AirScopeTheme.accent.opacity(0.18))
                                .foregroundStyle(AirScopeTheme.accentBright)
                                .clipShape(Capsule())
                        }

                        Divider()

                        HStack {
                            InfoPill(label: "AP Brand", value: engine.snapshot.apBrand)
                            Spacer()
                            InfoPill(label: "BSSID (MAC)", value: displayBSSID, mono: true)
                        }
                    }
                    .padding(16)
                    .background(.ultraThinMaterial)
                    .clipShape(RoundedRectangle(cornerRadius: 14))

                    // Location Permission Callout (if needed by iOS for SSID/BSSID)
                    if !engine.snapshot.locationAuthorized {
                        HStack(spacing: 12) {
                            Image(systemName: "location.circle.fill")
                                .font(.title2)
                                .foregroundStyle(AirScopeTheme.warn)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Enable Location for SSID & AP Brand")
                                    .font(.subheadline.bold())
                                Text("iOS requires While-Using Location access to read your Wi-Fi SSID and BSSID.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Allow") {
                                engine.requestLocationPermission()
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(AirScopeTheme.accent)
                        }
                        .padding(12)
                        .background(AirScopeTheme.warn.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 12))
                    }

                    // 4-Card Real-Time Telemetry Grid
                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
                        KPICard(title: "Local IPv4", value: engine.snapshot.localIP, sub: "Interface \(engine.snapshot.interfaceName)", mono: true)
                        KPICard(title: "Router Gateway", value: engine.snapshot.gatewayGuess, sub: "Subnet \(engine.snapshot.subnetMask)", mono: true)
                        KPICard(title: "VPN / Tunnel", value: engine.snapshot.isVPNActive ? "Active" : "Direct", sub: engine.snapshot.isVPNActive ? "Encrypted tunnel detected" : "No utun interface", accentColor: engine.snapshot.isVPNActive ? AirScopeTheme.good : AirScopeTheme.warn)
                        KPICard(title: "Privacy Shield", value: privacyMask ? "Masked" : "Visible", sub: "100% Local • Offline", accentColor: privacyMask ? AirScopeTheme.accentBright : .primary)
                    }

                    // Honest iOS Sandbox Note
                    VStack(alignment: .leading, spacing: 6) {
                        Label("iOS Platform Note", systemImage: "info.circle")
                            .font(.caption.bold())
                            .foregroundStyle(.secondary)
                        Text("Apple iOS restricts third-party apps from scanning nearby neighbor Wi-Fi channels and raw 802.11 Beacons. Use LAN Scan and Live Ping below for full local network diagnostics on your iPhone 13.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .background(Color.secondary.opacity(0.08))
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                }
                .padding()
            }
            .navigationTitle("AirScope")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        privacyMask.toggle()
                    } label: {
                        Image(systemName: privacyMask ? "eye.slash.fill" : "eye")
                            .foregroundStyle(AirScopeTheme.accentBright)
                    }
                    .accessibilityLabel("Toggle Privacy Mask")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        engine.refreshWiFiSnapshot()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .foregroundStyle(AirScopeTheme.accentBright)
                    }
                    .accessibilityLabel("Refresh Wi-Fi Info")
                }
            }
        }
    }

    private var displaySSID: String {
        privacyMask ? APBrandLookup.maskSSID(engine.snapshot.ssid) : engine.snapshot.ssid
    }

    private var displayBSSID: String {
        privacyMask ? APBrandLookup.maskMAC(engine.snapshot.bssid) : engine.snapshot.bssid
    }
}

// MARK: - 2. LAN Scanner View

struct LANScannerView: View {
    @ObservedObject var engine: NetworkEngine

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if engine.isScanningLAN {
                    VStack(spacing: 6) {
                        ProgressView(value: engine.lanProgress)
                            .tint(AirScopeTheme.accentBright)
                        Text("Scanning subnet \(engine.snapshot.localIP)... \(Int(engine.lanProgress * 100))%")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding()
                }

                if engine.devices.isEmpty && !engine.isScanningLAN {
                    VStack(spacing: 12) {
                        Spacer()
                        Image(systemName: "network")
                            .font(.system(size: 46))
                            .foregroundStyle(AirScopeTheme.accentBright)
                        Text("Local Wi-Fi Device Scanner")
                            .font(.headline)
                        Text("Tap Scan to discover routers and active devices on your current Wi-Fi network.")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 32)
                        Button("Start LAN Scan") {
                            engine.startLANScan()
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(AirScopeTheme.accent)
                        Spacer()
                    }
                } else {
                    List(engine.devices) { dev in
                        HStack {
                            Image(systemName: dev.isGateway ? "wifi.router.fill" : "desktopcomputer")
                                .font(.title3)
                                .foregroundStyle(dev.isGateway ? AirScopeTheme.good : AirScopeTheme.accentBright)
                                .frame(width: 28)

                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text(dev.ip)
                                        .font(.system(.body, design: .monospaced).bold())
                                    if dev.isGateway {
                                        Text("Gateway")
                                            .font(.caption2.bold())
                                            .padding(.horizontal, 6)
                                            .padding(.vertical, 2)
                                            .background(AirScopeTheme.good.opacity(0.2))
                                            .foregroundStyle(AirScopeTheme.good)
                                            .clipShape(Capsule())
                                    }
                                }
                                Text(dev.hostname)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text("Ports: " + dev.openPorts.map(String.init).joined(separator: ", "))
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(String(format: "%.0f ms", dev.latencyMs))
                                .font(.caption.monospaced().bold())
                                .foregroundStyle(dev.latencyMs < 25 ? AirScopeTheme.good : AirScopeTheme.warn)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .navigationTitle("LAN Scan (\(engine.devices.count))")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(engine.isScanningLAN ? "Stop" : "Scan") {
                        if engine.isScanningLAN {
                            engine.stopLANScan()
                        } else {
                            engine.startLANScan()
                        }
                    }
                    .tint(AirScopeTheme.accentBright)
                }
            }
        }
    }
}

// MARK: - 3. Live Ping Monitor View

struct PingMonitorView: View {
    @ObservedObject var engine: NetworkEngine

    var body: some View {
        NavigationStack {
            VStack(spacing: 14) {
                HStack(spacing: 10) {
                    TextField("Host / IP (e.g. 192.168.1.1)", text: $engine.pingHost)
                        .textFieldStyle(.roundedBorder)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button(engine.isPinging ? "Stop" : "Start") {
                        engine.togglePing()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(engine.isPinging ? AirScopeTheme.danger : AirScopeTheme.accent)
                }
                .padding(.horizontal)

                // Stats Strip
                let stats = engine.pingStats
                LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                    KPICard(title: "Avg Latency", value: String(format: "%.1f ms", stats.avg), sub: String(format: "Min %.0f / Max %.0f", stats.min, stats.max), mono: true)
                    KPICard(title: "Jitter", value: String(format: "%.1f ms", stats.jitter), sub: "Stability", mono: true)
                    KPICard(title: "Packet Loss", value: String(format: "%.0f%%", stats.lossPct), sub: "\(engine.pingSamples.count) samples", accentColor: stats.lossPct > 5 ? AirScopeTheme.danger : AirScopeTheme.good)
                }
                .padding(.horizontal)

                // Live Latency Bar Chart
                VStack(alignment: .leading, spacing: 8) {
                    Text("Real-Time Latency History")
                        .font(.caption.bold())
                        .foregroundStyle(.secondary)
                    GeometryReader { geo in
                        let maxVal = max(50.0, engine.pingSamples.compactMap(\.latencyMs).max() ?? 50.0)
                        HStack(alignment: .bottom, spacing: 3) {
                            ForEach(engine.pingSamples) { s in
                                if let ms = s.latencyMs {
                                    let ratio = min(1.0, max(0.08, ms / maxVal))
                                    RoundedRectangle(cornerRadius: 2)
                                        .fill(ms < 40 ? AirScopeTheme.good : (ms < 100 ? AirScopeTheme.warn : AirScopeTheme.danger))
                                        .frame(height: geo.size.height * ratio)
                                } else {
                                    RoundedRectangle(cornerRadius: 2)
                                        .fill(AirScopeTheme.danger.opacity(0.6))
                                        .frame(height: geo.size.height * 0.2)
                                }
                            }
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomLeading)
                    }
                    .frame(height: 150)
                }
                .padding()
                .background(.ultraThinMaterial)
                .clipShape(RoundedRectangle(cornerRadius: 14))
                .padding(.horizontal)

                Spacer()
            }
            .padding(.top, 8)
            .navigationTitle("Live Ping")
        }
    }
}

// MARK: - 4. Security & Info View

struct SecurityView: View {
    @Binding var privacyMask: Bool
    @Binding var requireFaceID: Bool

    var body: some View {
        NavigationStack {
            List {
                Section("Privacy & App Lock") {
                    Toggle("Privacy Mask (Hide SSID & MAC)", isOn: $privacyMask)
                        .tint(AirScopeTheme.accentBright)
                    Toggle("Require Face ID / Passcode Lock", isOn: $requireFaceID)
                        .tint(AirScopeTheme.accentBright)
                }

                Section("Architecture & Data Access") {
                    LabeledContent("Network Telemetry", value: "None (100% Local)")
                    LabeledContent("Third-Party SDKs", value: "0 (Apple Native Only)")
                    LabeledContent("Wi-Fi API", value: "NEHotspotNetwork + NWPath")
                    LabeledContent("LAN Discovery", value: "Local Subnet Only")
                }

                Section("About AirScope") {
                    LabeledContent("Version", value: "3.0.3 (iOS)")
                    LabeledContent("License", value: "MIT Open Source")
                    Link("GitHub Repository", destination: URL(string: "https://github.com/dyemspol/Airscope")!)
                        .foregroundStyle(AirScopeTheme.accentBright)
                }
            }
            .navigationTitle("Security")
        }
    }
}

// MARK: - Lock Screen (Face ID / Passcode)

struct LockScreenView: View {
    let onUnlock: () -> Void
    @State private var errorMsg = ""

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 56))
                .foregroundStyle(AirScopeTheme.accentBright)
            Text("AirScope Locked")
                .font(.title2.bold())
            Text("Authenticate with Face ID or Passcode to view live network telemetry.")
                .font(.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 32)
            if !errorMsg.isEmpty {
                Text(errorMsg)
                    .font(.caption)
                    .foregroundStyle(AirScopeTheme.danger)
            }
            Button("Unlock AirScope") {
                authenticate()
            }
            .buttonStyle(.borderedProminent)
            .tint(AirScopeTheme.accent)
        }
        .onAppear { authenticate() }
    }

    private func authenticate() {
        let ctx = LAContext()
        var err: NSError?
        if ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &err) {
            ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Unlock AirScope") { ok, evalErr in
                DispatchQueue.main.async {
                    if ok {
                        onUnlock()
                    } else {
                        errorMsg = evalErr?.localizedDescription ?? "Authentication failed."
                    }
                }
            }
        } else {
            onUnlock()
        }
    }
}

// MARK: - Reusable Small Components

private struct InfoPill: View {
    let label: String
    let value: String
    var mono: Bool = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(mono ? .system(.subheadline, design: .monospaced).bold() : .subheadline.bold())
        }
    }
}

private struct KPICard: View {
    let title: String
    let value: String
    let sub: String
    var mono: Bool = false
    var accentColor: Color = .primary

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(value)
                .font(mono ? .system(.headline, design: .monospaced).bold() : .headline.bold())
                .foregroundStyle(accentColor)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(sub)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.ultraThinMaterial)
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}
