import Foundation
import Network
import NetworkExtension
import CoreLocation
import Darwin

// MARK: - Models

struct WiFiSnapshot {
    var ssid: String = "Not Connected"
    var bssid: String = "—"
    var apBrand: String = "—"
    var localIP: String = "—"
    var subnetMask: String = "—"
    var gatewayGuess: String = "—"
    var interfaceName: String = "en0"
    var connectionType: String = "Detecting..."
    var isConnectedWiFi: Bool = false
    var isVPNActive: Bool = false
    var locationAuthorized: Bool = false
    var lastUpdated: Date = Date()
}

struct DiscoveredDevice: Identifiable, Hashable {
    let id: String
    let ip: String
    let hostname: String
    let openPorts: [Int]
    let latencyMs: Double
    let isGateway: Bool
}

struct PingSample: Identifiable {
    let id = UUID()
    let timestamp: Date
    let latencyMs: Double? // nil = timeout / packet loss
}

// MARK: - OUI / AP Brand Lookup

enum APBrandLookup {
    private static let ouiBrands: [String: String] = [
        "60123C": "Ruijie", "58696C": "Ruijie", "001A4D": "Ruijie", "14144B": "Ruijie", "800588": "Ruijie",
        "E0E1A9": "LB-LINK",
        "200DB0": "Comfast", "40A5EF": "Comfast",
        "04D4C4": "ASUS", "0C9D92": "ASUS", "107B44": "ASUS", "244BFE": "ASUS", "305A3A": "ASUS", "F02F74": "ASUS",
        "18E829": "Ubiquiti", "0418D6": "Ubiquiti", "24A43C": "Ubiquiti", "7483C2": "Ubiquiti", "788A20": "Ubiquiti", "F09FC2": "Ubiquiti",
        "A42BB0": "TP-Link", "085700": "TP-Link", "14CC20": "TP-Link", "18D6C7": "TP-Link", "50C7BF": "TP-Link", "60E327": "TP-Link", "B0BE76": "TP-Link", "C025E9": "TP-Link", "E848B8": "TP-Link",
        "548998": "Huawei", "001E10": "Huawei", "04F938": "Huawei", "283152": "Huawei", "70723C": "Huawei", "E0247F": "Huawei",
        "0019C6": "ZTE", "146080": "ZTE", "48282F": "ZTE", "78312B": "ZTE", "DC7144": "ZTE",
        "000AC2": "FiberHome", "048D38": "FiberHome", "2C9E5F": "FiberHome", "68A0F6": "FiberHome", "C850E9": "FiberHome",
        "204E7F": "Netgear", "001F33": "Netgear", "288088": "Netgear", "30469A": "Netgear", "744401": "Netgear", "A040A0": "Netgear",
        "C83A35": "Tenda", "0495E6": "Tenda", "500FF5": "Tenda", "D83214": "Tenda",
        "34E894": "Mercusys", "C006C3": "Mercusys", "98254A": "Mercusys",
        "001B11": "D-Link", "1062EB": "D-Link", "28107B": "D-Link", "FC7516": "D-Link",
        "000F66": "Linksys", "00259C": "Linksys", "48F8B3": "Linksys",
        "001E13": "Cisco", "2C542D": "Cisco", "CC46D6": "Cisco",
        "000B86": "Aruba", "24DE9A": "Aruba", "6CF37F": "Aruba",
        "4C5E0C": "MikroTik", "D4CA6D": "MikroTik", "C4AD34": "MikroTik", "B869F4": "MikroTik",
        "0017F2": "Apple", "28CFE9": "Apple", "68A86D": "Apple", "A483E7": "Apple", "F01898": "Apple",
        "009EC8": "Xiaomi", "286C07": "Xiaomi", "640980": "Xiaomi", "C40BCB": "Xiaomi",
        "30C50F": "OPPO",
        "E4956E": "GL.iNet", "9483C4": "GL.iNet",
        "000456": "Cambium", "BC9FEF": "Cambium"
    ]

    static func lookup(bssid: String, ssid: String = "") -> String {
        let hex = bssid.replacingOccurrences(of: ":", with: "")
            .replacingOccurrences(of: "-", with: "")
            .uppercased()
        if hex.count >= 6 {
            let prefix = String(hex.prefix(6))
            if let brand = ouiBrands[prefix] {
                return brand
            }
            // Check locally administered bit stripped
            if let firstByte = UInt8(String(prefix.prefix(2)), radix: 16), (firstByte & 0x02) != 0 {
                let alt = String(format: "%02X", firstByte & ~0x02) + String(prefix.dropFirst(2))
                if let brand = ouiBrands[alt] {
                    return brand
                }
            }
        }
        let low = ssid.lowercased()
        if low.contains("tp-link") || low.contains("archer") { return "TP-Link" }
        if low.contains("asus") { return "ASUS" }
        if low.contains("huawei") || low.contains("pldt") { return "Huawei / ISP" }
        if low.contains("netgear") { return "Netgear" }
        if low.contains("unifi") { return "Ubiquiti" }
        if low.contains("ruijie") || low.contains("reyee") { return "Ruijie" }
        if low.contains("tenda") { return "Tenda" }
        return "Unknown"
    }

    static func maskMAC(_ mac: String) -> String {
        let parts = mac.split(separator: ":")
        guard parts.count == 6 else { return mac }
        return "\(parts[0]):\(parts[1]):\(parts[2]):**:**:**"
    }

    static func maskSSID(_ ssid: String) -> String {
        guard ssid.count > 4, ssid != "Not Connected" else { return ssid }
        return "\(ssid.prefix(2))****\(ssid.suffix(2))"
    }
}

// MARK: - Live Network Engine

@MainActor
final class NetworkEngine: NSObject, ObservableObject, CLLocationManagerDelegate {
    @Published var snapshot = WiFiSnapshot()
    @Published var devices: [DiscoveredDevice] = []
    @Published var isScanningLAN = false
    @Published var lanProgress: Double = 0.0

    @Published var pingHost: String = "1.1.1.1"
    @Published var pingPort: UInt16 = 443
    @Published var isPinging = false
    @Published var pingSamples: [PingSample] = []

    private let pathMonitor = NWPathMonitor()
    private let monitorQueue = DispatchQueue(label: "com.dyemspol.airscope.path")
    private let locationManager = CLLocationManager()
    private var refreshTimer: Timer?
    private var pingTask: Task<Void, Never>?
    private var lanTask: Task<Void, Never>?

    override init() {
        super.init()
        locationManager.delegate = self
        startMonitoring()
    }

    func requestLocationPermission() {
        locationManager.requestWhenInUseAuthorization()
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            self.refreshWiFiSnapshot()
        }
    }

    func startMonitoring() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            let connType: String
            if path.usesInterfaceType(.wifi) {
                connType = "Wi-Fi"
            } else if path.usesInterfaceType(.cellular) {
                connType = "Cellular"
            } else if path.usesInterfaceType(.wiredEthernet) {
                connType = "Ethernet"
            } else {
                connType = path.status == .satisfied ? "Online" : "Offline"
            }
            let isWifi = path.usesInterfaceType(.wifi)
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.snapshot.connectionType = connType
                self.snapshot.isConnectedWiFi = isWifi
                self.refreshWiFiSnapshot()
            }
        }
        pathMonitor.start(queue: monitorQueue)
        refreshWiFiSnapshot()

        refreshTimer?.invalidate()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshWiFiSnapshot()
            }
        }
    }

    func refreshWiFiSnapshot() {
        let auth = locationManager.authorizationStatus
        snapshot.locationAuthorized = (auth == .authorizedWhenInUse || auth == .authorizedAlways)

        let iface = readLocalInterfaces()
        snapshot.localIP = iface.ip
        snapshot.subnetMask = iface.mask
        snapshot.gatewayGuess = iface.gatewayGuess
        snapshot.interfaceName = iface.name
        snapshot.isVPNActive = iface.vpnActive
        snapshot.lastUpdated = Date()

        if pingHost == "1.1.1.1" && iface.gatewayGuess != "—" && !isPinging && pingSamples.isEmpty {
            pingHost = iface.gatewayGuess
            pingPort = 80
        }

        NEHotspotNetwork.fetchCurrent { [weak self] network in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let net = network {
                    let bssidUpper = net.bssid.uppercased()
                    self.snapshot.ssid = net.ssid
                    self.snapshot.bssid = bssidUpper
                    self.snapshot.apBrand = APBrandLookup.lookup(bssid: bssidUpper, ssid: net.ssid)
                } else if !self.snapshot.isConnectedWiFi {
                    self.snapshot.ssid = "Not Connected"
                    self.snapshot.bssid = "—"
                    self.snapshot.apBrand = "—"
                } else if !self.snapshot.locationAuthorized {
                    self.snapshot.ssid = "Grant Location to read SSID"
                    self.snapshot.bssid = "—"
                    self.snapshot.apBrand = "—"
                }
            }
        }
    }

    // MARK: - POSIX Interface Reader

    private func readLocalInterfaces() -> (ip: String, mask: String, gatewayGuess: String, name: String, vpnActive: Bool) {
        var ip = "—"
        var mask = "—"
        var gw = "—"
        var ifaceName = "en0"
        var vpnActive = false

        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
            return (ip, mask, gw, ifaceName, vpnActive)
        }
        defer { freeifaddrs(ifaddr) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = ptr {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let name = String(cString: current.pointee.ifa_name)

            if isUp && (name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp")) {
                if let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
                    vpnActive = true
                }
            }

            if isUp && name == "en0",
               let addr = current.pointee.ifa_addr,
               addr.pointee.sa_family == UInt8(AF_INET) {
                var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                getnameinfo(addr, socklen_t(addr.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST)
                ip = String(cString: hostBuf)
                ifaceName = name

                if let netmask = current.pointee.ifa_netmask {
                    var maskBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    getnameinfo(netmask, socklen_t(netmask.pointee.sa_len), &maskBuf, socklen_t(maskBuf.count), nil, 0, NI_NUMERICHOST)
                    mask = String(cString: maskBuf)
                }

                let octets = ip.split(separator: ".")
                if octets.count == 4 {
                    gw = "\(octets[0]).\(octets[1]).\(octets[2]).1"
                }
            }
            ptr = current.pointee.ifa_next
        }
        return (ip, mask, gw, ifaceName, vpnActive)
    }

    // MARK: - Asynchronous LAN Subnet Scanner

    func startLANScan() {
        lanTask?.cancel()
        let octets = snapshot.localIP.split(separator: ".")
        guard octets.count == 4 else { return }
        let prefix = "\(octets[0]).\(octets[1]).\(octets[2])"
        let gwIP = snapshot.gatewayGuess

        devices = []
        isScanningLAN = true
        lanProgress = 0.0

        lanTask = Task {
            let total = 254
            let batchSize = 32
            var completed = 0

            for start in stride(from: 1, through: total, by: batchSize) {
                if Task.isCancelled { break }
                let end = min(start + batchSize - 1, total)
                await withTaskGroup(of: DiscoveredDevice?.self) { group in
                    for host in start...end {
                        let ip = "\(prefix).\(host)"
                        group.addTask {
                            await Self.probeHost(ip: ip, isGateway: ip == gwIP)
                        }
                    }
                    for await result in group {
                        completed += 1
                        if let dev = result {
                            self.devices.append(dev)
                            self.devices.sort { lhs, rhs in
                                if lhs.isGateway != rhs.isGateway { return lhs.isGateway }
                                return Self.ipSortKey(lhs.ip) < Self.ipSortKey(rhs.ip)
                            }
                        }
                    }
                }
                self.lanProgress = Double(completed) / Double(total)
            }
            self.isScanningLAN = false
            self.lanProgress = 1.0
        }
    }

    func stopLANScan() {
        lanTask?.cancel()
        isScanningLAN = false
    }

    nonisolated private static func ipSortKey(_ ip: String) -> UInt32 {
        let p = ip.split(separator: ".").compactMap { UInt32($0) }
        guard p.count == 4 else { return 0 }
        return (p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]
    }

    nonisolated private static func probeHost(ip: String, isGateway: Bool) async -> DiscoveredDevice? {
        let ports: [UInt16] = [80, 443, 22, 53, 445, 8080, 62078]
        var open: [Int] = []
        var bestLatency: Double = .infinity

        for port in ports {
            if let ms = await tcpProbe(host: ip, port: port, timeoutMs: 280) {
                open.append(Int(port))
                bestLatency = min(bestLatency, ms)
                if open.count >= 3 { break }
            }
        }
        guard !open.isEmpty else { return nil }
        let hostName = reverseDNS(ip: ip) ?? (isGateway ? "Router / Gateway" : "Network Device")
        return DiscoveredDevice(
            id: ip,
            ip: ip,
            hostname: hostName,
            openPorts: open,
            latencyMs: bestLatency,
            isGateway: isGateway
        )
    }

    nonisolated private static func reverseDNS(ip: String) -> String? {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }
        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in>.size), &hostBuf, socklen_t(hostBuf.count), nil, 0, 0)
            }
        }
        guard res == 0 else { return nil }
        let name = String(cString: hostBuf)
        return (name.isEmpty || name == ip) ? nil : name
    }

    nonisolated static func tcpProbe(host: String, port: UInt16, timeoutMs: UInt64 = 1200) async -> Double? {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        let start = CFAbsoluteTimeGetCurrent()
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let queue = DispatchQueue(label: "com.dyemspol.airscope.probe")

        return await withCheckedContinuation { continuation in
            let lock = NSLock()
            var finished = false

            func finish(_ value: Double?) {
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
                    let elapsed = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
                    finish(elapsed)
                case .failed, .cancelled:
                    finish(nil)
                default:
                    break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + .milliseconds(Int(timeoutMs))) {
                finish(nil)
            }
        }
    }

    // MARK: - Live Ping Monitor

    func togglePing() {
        if isPinging {
            stopPing()
        } else {
            startPing()
        }
    }

    func startPing() {
        pingTask?.cancel()
        isPinging = true
        let targetHost = pingHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetPort = pingPort
        guard !targetHost.isEmpty else {
            isPinging = false
            return
        }
        pingTask = Task {
            while !Task.isCancelled {
                let ms = await Self.tcpProbe(host: targetHost, port: targetPort, timeoutMs: 1500)
                self.pingSamples.append(PingSample(timestamp: Date(), latencyMs: ms))
                if self.pingSamples.count > 40 {
                    self.pingSamples.removeFirst(self.pingSamples.count - 40)
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    func stopPing() {
        pingTask?.cancel()
        isPinging = false
    }

    var pingStats: (min: Double, avg: Double, max: Double, jitter: Double, lossPct: Double) {
        guard !pingSamples.isEmpty else { return (0, 0, 0, 0, 0) }
        let ok = pingSamples.compactMap(\.latencyMs)
        let lossPct = Double(pingSamples.count - ok.count) / Double(pingSamples.count) * 100.0
        guard !ok.isEmpty else { return (0, 0, 0, 0, lossPct) }
        let minV = ok.min() ?? 0
        let maxV = ok.max() ?? 0
        let avgV = ok.reduce(0, +) / Double(ok.count)
        var jitter = 0.0
        if ok.count >= 2 {
            var diffs = 0.0
            for i in 1..<ok.count { diffs += abs(ok[i] - ok[i - 1]) }
            jitter = diffs / Double(ok.count - 1)
        }
        return (minV, avgV, maxV, jitter, lossPct)
    }
}
