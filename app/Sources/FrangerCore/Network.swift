import Foundation

public struct ListeningService: Identifiable, Sendable, Hashable, Codable {
    public var id: String { "\(pid):\(address):\(port)" }
    public let pid: Int
    public let command: String
    public let address: String
    public let port: Int
    public var isAllInterfaces: Bool { address == "*" || address == "0.0.0.0" || address == "[::]" || address == "::" }
    public var knownService: String? {
        if command == "ControlCenter" && (port == 5000 || port == 7000) { return "AirPlay Receiver" }
        if command == "rapportd" { return "Continuity / Handoff" }
        return Network.knownPorts[port]
    }
}

public enum Network {
    static let knownPorts: [Int: String] = [
        5432: "PostgreSQL", 3306: "MySQL", 33060: "MySQL X", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
        11211: "Memcached", 5672: "RabbitMQ", 15672: "RabbitMQ admin", 8983: "Solr", 9000: "PHP-FPM / MinIO",
        2375: "Docker API (unencrypted)", 5984: "CouchDB", 7474: "Neo4j", 8086: "InfluxDB", 1433: "SQL Server",
    ]
    /// Databases and control planes that should normally bind to localhost on a laptop.
    static let sensitivePorts: Set<Int> = [5432, 3306, 33060, 6379, 27017, 9200, 11211, 5672, 15672, 8983, 2375, 5984, 7474, 8086, 1433]

    /// TCP listeners visible to this user (lsof can't see other users' sockets without root — a coverage gap).
    public static func listeners() -> [ListeningService] {
        let r = Subprocess.run("/usr/sbin/lsof", ["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"], timeout: 15)
        var out: Set<ListeningService> = []
        var pid = 0, cmd = ""
        for line in r.stdout.split(separator: "\n") {
            guard let tag = line.first else { continue }
            let value = String(line.dropFirst())
            switch tag {
            case "p": pid = Int(value) ?? 0
            case "c": cmd = value
            case "n":
                guard let colon = value.lastIndex(of: ":"), let port = Int(value[value.index(after: colon)...]) else { continue }
                out.insert(ListeningService(pid: pid, command: cmd, address: String(value[..<colon]), port: port))
            default: break
            }
        }
        return out.sorted { ($0.port, $0.address) < ($1.port, $1.address) }
    }

    public static func findings(from services: [ListeningService], firewallOn: Bool?) -> [Finding] {
        services.filter { $0.isAllInterfaces && sensitivePorts.contains($0.port) }.map { s in
            let name = s.knownService ?? "Service"
            return Finding(
                rule: "network.exposed-dev-service", title: "\(name) is listening on all network interfaces",
                severity: firewallOn == true ? .low : .high, confidence: .confirmed, category: .network,
                asset: "\(s.command) on port \(s.port)",
                evidence: "\(s.command) (pid \(s.pid)) listening on \(s.address):\(s.port)" + (firewallOn == true ? "; application firewall is on" : "; application firewall is off"),
                why: "Development databases usually have weak or no passwords. Bound to all interfaces, anyone on the same Wi-Fi can try to connect.",
                recommendation: "Bind it to 127.0.0.1 (e.g. `listen_addresses = 'localhost'` for PostgreSQL, `bind-address = 127.0.0.1` for MySQL, `bind 127.0.0.1` for Redis), or turn on the firewall.",
                limitations: "Only sockets owned by your user are visible without elevated privileges.")
        }
    }
}
