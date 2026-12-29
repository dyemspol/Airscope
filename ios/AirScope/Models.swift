import Foundation

struct CurrentNetworkInfo {
    var isConnected: Bool = false
    var interfaceType: String = "Checking..."
    var interfaceName: String = "en0"
    var ssid: String = "Not Available"
    var bssid: String = ""
    var apBrand: String = ""
    var localIP: String = "—"
    var subnetMask: String = "—"
    var gatewayGuess: String = "—"
    var isExpensive: Bool = false
    var isConstrained: Bool = false
    var supportsIPv6: Bool = false
    var usesVPN: Bool = false
    var securityNote: String = "Monitoring..."
}

struct DiscoveredHost: Identifiable, Hashable {
    let id: String
    let ip: String
    let role: String
    let latencyMs: Int
    let openPorts: [Int]
    let hint: String
}

struct SecurityCheckItem: Identifiable {
    let id = UUID()
    let title: String
    let status: String
    let isSafe: Bool
    let detail: String
}

struct LatencySample: Identifiable {
    let id = UUID()
    let timestamp: Date
    let ms: Double
}

enum BrandDetector {
    private static let ouiTable: [String: String] = [
        "04D4C4": "ASUS", "0C9D92": "ASUS", "107B44": "ASUS", "244BFE": "ASUS",
        "18E829": "Ubiquiti", "0418D6": "Ubiquiti", "7483C2": "Ubiquiti", "788A20": "Ubiquiti",
        "A42BB0": "TP-Link", "50C7BF": "TP-Link", "C025E9": "TP-Link", "14CC20": "TP-Link",
        "60123C": "Ruijie", "58696C": "Ruijie", "001A4D": "Ruijie",
        "E0E1A9": "LB-LINK", "200DB0": "Comfast", "40A5EF": "Comfast",
        "548998": "Huawei", "001E10": "Huawei", "283152": "Huawei", "70723C": "Huawei",
        "204E7F": "Netgear", "A040A0": "Netgear", "288088": "Netgear",
        "0019C6": "ZTE", "146080": "ZTE", "48282F": "ZTE",
        "000AC2": "FiberHome", "048D38": "FiberHome", "68A0F6": "FiberHome",
        "4C5E0C": "MikroTik", "D4CA6D": "MikroTik", "C4AD34": "MikroTik",
        "C83A35": "Tenda", "0495E6": "Tenda", "34E894": "Mercusys",
        "0017F2": "Apple", "28CFE9": "Apple", "F01898": "Apple",
        "001E13": "Cisco", "000B86": "Aruba", "24DE9A": "Aruba",
        "009EC8": "Xiaomi", "286C07": "Xiaomi", "30C50F": "OPPO",
    ]

    static func detect(bssid: String, ssid: String = "") -> String {
        let clean = bssid
            .replacingOccurrences(of: ":", with: "")
            .replacingOccurrences(of: "-", with: "")
            .uppercased()
        if clean.count >= 6 {
            let prefix = String(clean.prefix(6))
            if let brand = ouiTable[prefix] {
                return brand
            }
        }
        let low = ssid.lowercased()
        let hints: [(String, String)] = [
            ("asus", "ASUS"), ("tp-link", "TP-Link"), ("archer", "TP-Link"),
            ("unifi", "Ubiquiti"), ("ruijie", "Ruijie"), ("reyee", "Ruijie"),
            ("huawei", "Huawei"), ("pldt", "Huawei / FiberHome"), ("zte", "ZTE"),
            ("netgear", "Netgear"), ("tenda", "Tenda"), ("mikrotik", "MikroTik"),
            ("comfast", "Comfast"), ("linksys", "Linksys"), ("d-link", "D-Link"),
        ]
        for (needle, brand) in hints where low.contains(needle) {
            return brand
        }
        return ""
    }

    static func maskText(_ text: String) -> String {
        guard text.count > 4 else { return "****" }
        return "\(text.prefix(2))****\(text.suffix(2))"
    }
}
