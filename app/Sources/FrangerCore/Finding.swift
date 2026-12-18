import Foundation

public enum Severity: Int, Sendable, Codable, Comparable, CaseIterable {
    case info = 0, low, medium, high, critical

    public static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }

    public var label: String {
        switch self {
        case .info: "Info"
        case .low: "Low"
        case .medium: "Medium"
        case .high: "High"
        case .critical: "Critical"
        }
    }
}

public enum Confidence: String, Sendable, Codable {
    case confirmed, likely, possible
}

public enum FindingCategory: String, Sendable, Codable, CaseIterable {
    case secrets = "Secrets"
    case credentials = "Credentials"
    case system = "System"
    case persistence = "Persistence"
    case network = "Network"
    case dependencies = "Dependencies"
    case projects = "Projects"
}

/// A finding never carries secret values: evidence is a redacted, human-readable description.
public struct Finding: Identifiable, Sendable, Hashable, Codable {
    public let id: String // stable: derived from rule + asset, so rescans update rather than duplicate
    public let rule: String
    public let title: String
    public let severity: Severity
    public let confidence: Confidence
    public let category: FindingCategory
    public let asset: String
    public internal(set) var evidence: String
    public let why: String
    public let recommendation: String
    public let limitations: String?
    public let path: String? // file the finding is about, for "Show in Finder"
    public let firstSeen: Date

    public init(rule: String, title: String, severity: Severity, confidence: Confidence,
                category: FindingCategory, asset: String, evidence: String, why: String,
                recommendation: String, limitations: String? = nil, path: String? = nil, firstSeen: Date = Date()) {
        self.id = rule + "|" + asset
        self.rule = rule
        self.title = title
        self.severity = severity
        self.confidence = confidence
        self.category = category
        self.asset = asset
        self.evidence = evidence
        self.why = why
        self.recommendation = recommendation
        self.limitations = limitations
        self.path = path
        self.firstSeen = firstSeen
    }

    /// Same finding with the date it was first observed, from the history store.
    public func withFirstSeen(_ date: Date) -> Finding {
        Finding(rule: rule, title: title, severity: severity, confidence: confidence, category: category, asset: asset,
                evidence: evidence, why: why, recommendation: recommendation, limitations: limitations, path: path,
                firstSeen: date)
    }
}
