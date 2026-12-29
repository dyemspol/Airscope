import Foundation
import Network
import NetworkExtension
import CoreLocation
import Darwin

@MainActor
final class NetworkEngine: NSObject, ObservableObject, CLLocationManagerDelegate {
    @Published var info = CurrentNetworkInfo()
    @Published var hosts: [DiscoveredHost] = []
    @Published var latencyHistory: [LatencySample] = []
    @Published var currentLatencyMs: Int = 0
    @Published var jitterMs: Int = 0
    @Published var isScanningLAN: Bool = false
    @Published var lastUpdated: Date = Date()
    @Published var securityChecks: [SecurityCheckItem] = []

    private let monitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "com.dyemspol.airscope.pathmonitor")
    private let locationManager = CLLocationManager()
    private var timer: Timer?

    override init() {
        super.init()
        locationManager.delegate = self
        startMonitoring()
    }

    func requestLocationPermission() {
        locationManager.requestWhenInUseAuthorization()
    }

    func startMonitoring() {
        monitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                self?.handlePathUpdate(path)
            }
        }
        monitor.start(queue: monitorQueue)
        refreshAll()

        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.measureGatewayLatency()
            }
        }
    }

    func refreshAll() {
        readLocalInterfaces()
        fetchCurrentHotspot()
        measureGatewayLatency()
        evaluateSecurity()
        lastUpdated = Date()
    }

    private func handlePathUpdate(_ path: NWPath) {
        info.isConnected = (path.status == .satisfied)
        info.isExpensive = path.isExpensive
        info.isConstrained = path.isConstrained
        info.supportsIPv6 = path.supportsIPv6
        if path.usesInterfaceType(.wifi) {
            info.interfaceType = "Wi-Fi"
        } else if path.usesInterfaceType(.cellular) {
            info.interfaceType = "Cellular"
        } else if path.usesInterfaceType(.wiredEthernet) {
            info.interfaceType = "Ethernet"
        } else {
            info.interfaceType = info.isConnected ? "Other" : "Offline"
        }
        readLocalInterfaces()
        fetchCurrentHotspot()
        evaluateSecurity()
        lastUpdated = Date()
    }

    private func readLocalInterfaces() {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else { return }
        defer { freeifaddrs(ifaddr) }

        var foundVPN = false
        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            let name = String(cString: current.pointee.ifa_name)
            if name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") {
                if (Int32(current.pointee.ifa_flags) & IFF_UP) != 0 {
                    foundVPN = true
                }
            }
            if let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                if name == "en0" || name == "en1" {
                    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    getnameinfo(addr, socklen_t(addr.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST)
                    let ip = String(cString: hostBuf)
                    info.localIP = ip
                    info.interfaceName = name

                    if let mask = current.pointee.ifa_netmask {
                        var maskBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                        getnameinfo(mask, socklen_t(mask.pointee.sa_len), &maskBuf, socklen_t(maskBuf.count), nil, 0, NI_NUMERICHOST)
                        info.subnetMask = String(cString: maskBuf)
                    }
                    let octets = ip.split(separator: ".")
                    if octets.count == 4 {
                        info.gatewayGuess = "\(octets[0]).\(octets[1]).\(octets[2]).1"
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        info.usesVPN = foundVPN
    }

    private func fetchCurrentHotspot() {
        NEHotspotNetwork.fetchCurrent { [weak self] network in
            Task { @MainActor in
                guard let self = self else { return }
                if let net = network {
                    self.info.ssid = net.ssid
                    self.info.bssid = net.bssid.uppercased()
                    self.info.apBrand = BrandDetector.detect(bssid: net.bssid, ssid: net.ssid)
                } else if self.info.interfaceType == "Wi-Fi" {
                    if self.info.ssid == "Not Available" {
                        self.info.ssid = "Wi-Fi (Grant Location for SSID)"
                    }
                }
                self.evaluateSecurity()
            }
        }
    }

    func measureGatewayLatency() {
        let target = (info.gatewayGuess != "—" && info.interfaceType == "Wi-Fi") ? info.gatewayGuess : "1.1.1.1"
        let port: UInt16 = (target == "1.1.1.1") ? 443 : 80
        Task.detached { [weak self] in
            let ms = await Self.tcpProbe(host: target, port: port, timeoutSec: 1.2)
            await MainActor.run {
                guard let self = self else { return }
                if let measured = ms {
                    let prev = self.currentLatencyMs
                    self.currentLatencyMs = measured
                    self.jitterMs = prev > 0 ? abs(measured - prev) : 0
                    self.latencyHistory.append(LatencySample(timestamp: Date(), ms: Double(measured)))
                    if self.latencyHistory.count > 24 {
                        self.latencyHistory.removeFirst()
                    }
                }
                self.lastUpdated = Date()
            }
        }
    }

    func scanLocalSubnet() {
        guard !isScanningLAN else { return }
        let octets = info.localIP.split(separator: ".")
        guard octets.count == 4 else { return }
        let prefix = "\(octets[0]).\(octets[1]).\(octets[2])"
        isScanningLAN = true
        hosts = []

        // Scan key router/AP/server host addresses quickly without flooding the LAN
        let candidateEnds = [1, 2, 3, 4, 5, 10, 20, 50, 100, 101, 102, 150, 200, 250, 254]
        let probePorts: [UInt16] = [80, 443, 22, 53, 8080]

        Task.detached { [weak self] in
            var found: [DiscoveredHost] = []
            await withTaskGroup(of: DiscoveredHost?.self) { group in
                for end in candidateEnds {
                    let ip = "\(prefix).\(end)"
                    group.addTask {
                        var open: [Int] = []
                        var bestMs = 999
                        for p in probePorts {
                            if let ms = await Self.tcpProbe(host: ip, port: p, timeoutSec: 0.45) {
                                open.append(Int(p))
                                bestMs = min(bestMs, ms)
                            }
                        }
                        guard !open.isEmpty else { return nil }
                        let role = (end == 1 || end == 254) ? "Router / Gateway" : "LAN Host / AP"
                        let hint: String
                        if open.contains(53) && (open.contains(80) || open.contains(443)) {
                            hint = "Wi-Fi Router / DNS Gateway"
                        } else if open.contains(22) {
                            hint = "Managed AP / Linux Host"
                        } else if open.contains(80) || open.contains(443) {
                            hint = "Web Admin / AP Portal"
                        } else {
                            hint = "Active Network Device"
                        }
                        return DiscoveredHost(id: ip, ip: ip, role: role, latencyMs: bestMs, openPorts: open, hint: hint)
                    }
                }
                for await item in group {
                    if let h = item { found.append(h) }
                }
            }
            found.sort { $0.latencyMs < $1.latencyMs }
            await MainActor.run {
                self?.hosts = found
                self?.isScanningLAN = false
                self?.evaluateSecurity()
            }
        }
    }

    private func evaluateSecurity() {
        var checks: [SecurityCheckItem] = []
        checks.append(
            SecurityCheckItem(
                title: "Local-Only Telemetry",
                status: "Protected",
                isSafe: true,
                detail: "Zero third-party analytics, zero cloud sync, zero background tracking."
            )
        )
        checks.append(
            SecurityCheckItem(
                title: "VPN / Encrypted Tunnel",
                status: info.usesVPN ? "Active" : "Not Detected",
                isSafe: info.usesVPN,
                detail: info.usesVPN
                    ? "Active VPN tunnel interface detected on this iPhone."
                    : "Traffic is sent directly over the current local Wi-Fi/cellular gateway."
            )
        )
        let hasPlainAdmin = hosts.contains { $0.openPorts.contains(80) && !$0.openPorts.contains(443) }
        checks.append(
            SecurityCheckItem(
                title: "Local Gateway HTTPS",
                status: hasPlainAdmin ? "HTTP Only" : "OK",
                isSafe: !hasPlainAdmin,
                detail: hasPlainAdmin
                    ? "A discovered router/AP exposes HTTP (port 80) without HTTPS (port 443)."
                    : "No HTTP-only gateway admin portal detected in the latest LAN scan."
            )
        )
        let goodLatency = currentLatencyMs == 0 || currentLatencyMs < 80
        checks.append(
            SecurityCheckItem(
                title: "Gateway Link Stability",
                status: currentLatencyMs > 0 ? "\(currentLatencyMs) ms" : "Measuring",
                isSafe: goodLatency,
                detail: goodLatency
                    ? "Gateway response time and jitter are healthy."
                    : "Elevated gateway latency detected — possible Wi-Fi congestion or interference."
            )
        )
        securityChecks = checks
    }

    nonisolated private static func tcpProbe(host: String, port: UInt16, timeoutSec: Double) async -> Int? {
        await withCheckedContinuation { continuation in
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!)
            let conn = NWConnection(to: endpoint, using: .tcp)
            let start = Date()
            var finished = false
            let lock = NSLock()

            func finish(_ value: Int?) {
                lock.lock()
                defer { lock.unlock() }
                guard !finished else { return }
                finished = true
                conn.cancel()
                continuation.resume(returning: value)
            }

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let elapsed = max(1, Int(Date().timeIntervalSince(start) * 1000.0))
                    finish(elapsed)
                case .failed, .cancelled:
                    finish(nil)
                default:
                    break
                }
            }
            conn.start(queue: DispatchQueue.global(qos: .utility))
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeoutSec) {
                finish(nil)
            }
        }
    }
}
