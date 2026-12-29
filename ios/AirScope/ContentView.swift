import SwiftUI

private let accentTeal = Color(red: 0.06, green: 0.46, blue: 0.43)
private let brightTeal = Color(red: 0.08, green: 0.72, blue: 0.65)

struct ContentView: View {
    @EnvironmentObject var engine: NetworkEngine
    @AppStorage("airscope_privacy") private var privacyMask: Bool = false

    var body: some View {
        TabView {
            DashboardTab(privacyMask: privacyMask)
                .tabItem { Label("Dashboard", systemImage: "dot.radiowaves.left.and.right") }

            LANScannerTab(privacyMask: privacyMask)
                .tabItem { Label("LAN / APs", systemImage: "network") }

            SecurityTab()
                .tabItem { Label("Security", systemImage: "checkmark.shield") }

            SettingsTab()
                .tabItem { Label("Settings", systemImage: "slider.horizontal.3") }
        }
        .tint(brightTeal)
    }
}

struct DashboardTab: View {
    @EnvironmentObject var engine: NetworkEngine
    let privacyMask: Bool

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    // 4-Card Real-Time Telemetry Grid (CERN-guided symmetry)
                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 10) {
                        KPICard(
                            title: "Connection",
                            value: engine.info.interfaceType,
                            sub: engine.info.isConnected ? "Live • \(engine.info.interfaceName)" : "Offline",
                            valueColor: engine.info.isConnected ? .green : .red
                        )
                        KPICard(
                            title: "Gateway Latency",
                            value: engine.currentLatencyMs > 0 ? "\(engine.currentLatencyMs) ms" : "—",
                            sub: "Jitter: \(engine.jitterMs) ms",
                            valueColor: engine.currentLatencyMs < 50 ? .green : .orange
                        )
                        KPICard(
                            title: "Local IP",
                            value: privacyMask ? BrandDetector.maskText(engine.info.localIP) : engine.info.localIP,
                            sub: "GW: \(privacyMask ? "Masked" : engine.info.gatewayGuess)",
                            valueColor: .primary
                        )
                        KPICard(
                            title: "AP Brand",
                            value: engine.info.apBrand.isEmpty ? "Local Wi-Fi" : engine.info.apBrand,
                            sub: engine.info.usesVPN ? "VPN Active" : "Direct Link",
                            valueColor: brightTeal
                        )
                    }

                    // Live Latency Sparkline Card
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("Real-Time Link Telemetry")
                                .font(.headline)
                            Spacer()
                            Text(engine.lastUpdated, style: .time)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        SparklineView(samples: engine.latencyHistory)
                            .frame(height: 82)
                    }
                    .padding(14)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))

                    // Current Network Details
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Active Wireless Interface")
                            .font(.headline)
                        DetailRow(label: "SSID", value: privacyMask ? BrandDetector.maskText(engine.info.ssid) : engine.info.ssid)
                        if !engine.info.bssid.isEmpty {
                            DetailRow(label: "BSSID (MAC)", value: privacyMask ? BrandDetector.maskText(engine.info.bssid) : engine.info.bssid, mono: true)
                        }
                        DetailRow(label: "Subnet Mask", value: engine.info.subnetMask, mono: true)
                        DetailRow(label: "IPv6 Ready", value: engine.info.supportsIPv6 ? "Yes" : "No")
                        DetailRow(label: "Low Data Mode", value: engine.info.isConstrained ? "On" : "Off")
                    }
                    .padding(14)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))

                    Button {
                        engine.requestLocationPermission()
                        engine.refreshAll()
                    } label: {
                        Label("Refresh & Grant Wi-Fi SSID Permission", systemImage: "arrow.clockwise")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(accentTeal)
                }
                .padding()
            }
            .navigationTitle("AirScope")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(action: { engine.refreshAll() }) {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
        }
    }
}

struct LANScannerTab: View {
    @EnvironmentObject var engine: NetworkEngine
    let privacyMask: Bool

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        engine.scanLocalSubnet()
                    } label: {
                        HStack {
                            Label(engine.isScanningLAN ? "Scanning Local Subnet..." : "Scan Local Router & APs", systemImage: "antenna.radiowaves.left.and.right")
                            Spacer()
                            if engine.isScanningLAN {
                                ProgressView()
                            }
                        }
                    }
                    .disabled(engine.isScanningLAN)
                }

                Section("Discovered Local Devices (\(engine.hosts.count))") {
                    if engine.hosts.isEmpty {
                        Text("Tap 'Scan Local Router & APs' to probe your Wi-Fi gateway and nearby local access points.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(engine.hosts) { host in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(privacyMask ? BrandDetector.maskText(host.ip) : host.ip)
                                        .font(.system(.body, design: .monospaced).bold())
                                    Spacer()
                                    Text("\(host.latencyMs) ms")
                                        .font(.caption.bold())
                                        .foregroundStyle(host.latencyMs < 20 ? .green : .orange)
                                }
                                Text("\(host.role) — \(host.hint)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text("Open Ports: \(host.openPorts.map(String.init).joined(separator: ", "))")
                                    .font(.caption2)
                                    .foregroundStyle(brightTeal)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }
            }
            .navigationTitle("LAN & APs")
        }
    }
}

struct SecurityTab: View {
    @EnvironmentObject var engine: NetworkEngine

    var body: some View {
        NavigationStack {
            List {
                Section("Real-Time Security Posture") {
                    ForEach(engine.securityChecks) { item in
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: item.isSafe ? "checkmark.shield.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(item.isSafe ? .green : .orange)
                                .font(.title3)
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text(item.title).font(.subheadline.bold())
                                    Spacer()
                                    Text(item.status)
                                        .font(.caption.bold())
                                        .foregroundStyle(item.isSafe ? .green : .orange)
                                }
                                Text(item.detail)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 3)
                    }
                }

                Section("Transparent Architecture & Data Access") {
                    DetailRow(label: "Cloud Telemetry", value: "None (100% Local)")
                    DetailRow(label: "iOS Sandbox APIs", value: "NWPathMonitor, NEHotspot")
                    DetailRow(label: "App Lock", value: "Face ID / Device Passcode")
                    DetailRow(label: "Data Storage", value: "Local Preferences Only")
                }
            }
            .navigationTitle("Security")
        }
    }
}

struct SettingsTab: View {
    @AppStorage("airscope_theme") private var themeMode: String = "dark"
    @AppStorage("airscope_applock") private var appLockEnabled: Bool = false
    @AppStorage("airscope_privacy") private var privacyMask: Bool = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Appearance") {
                    Picker("Theme", selection: $themeMode) {
                        Text("Modern Dark").tag("dark")
                        Text("Modern Light").tag("light")
                        Text("System").tag("system")
                    }
                }

                Section("Security & Privacy") {
                    Toggle("Require Face ID / Passcode Lock", isOn: $appLockEnabled)
                    Toggle("Privacy Mask (Hide IP / SSID / BSSID)", isOn: $privacyMask)
                }

                Section("About AirScope iOS") {
                    DetailRow(label: "Version", value: "3.0.2")
                    DetailRow(label: "Platform", value: "iOS 16+ (Native SwiftUI)")
                    Text("Note: Apple iOS restricts third-party apps from reading raw nearby Wi-Fi channel/beacon lists. For full 802.11 IE & PCAP inspection, use AirScope for Windows.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Settings")
        }
    }
}

struct KPICard: View {
    let title: String
    let value: String
    let sub: String
    let valueColor: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption.bold())
                .foregroundStyle(.secondary)
            Text(value)
                .font(.headline.bold())
                .foregroundStyle(valueColor)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(sub)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
    }
}

struct DetailRow: View {
    let label: String
    let value: String
    var mono: Bool = false

    var body: some View {
        HStack {
            Text(label)
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(mono ? .system(.subheadline, design: .monospaced) : .subheadline.weight(.medium))
                .multilineTextAlignment(.trailing)
        }
    }
}

struct SparklineView: View {
    let samples: [LatencySample]

    var body: some View {
        GeometryReader { geo in
            if samples.count < 2 {
                Text("Collecting live latency samples...")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                let maxVal = max(20.0, samples.map(\.ms).max() ?? 50.0)
                Path { path in
                    for (idx, s) in samples.enumerated() {
                        let x = geo.size.width * CGFloat(idx) / CGFloat(samples.count - 1)
                        let y = geo.size.height * (1.0 - CGFloat(s.ms / maxVal))
                        if idx == 0 {
                            path.move(to: CGPoint(x: x, y: y))
                        } else {
                            path.addLine(to: CGPoint(x: x, y: y))
                        }
                    }
                }
                .stroke(brightTeal, style: StrokeStyle(lineWidth: 2.5, lineCap: .round, lineJoin: .round))
            }
        }
    }
}
