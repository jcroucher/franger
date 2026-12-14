import Foundation

/// SSH wire encodings for the key types Franger's agent signs with (RFC 5656, RFC 8709).
public enum SSHEncoding {
    /// ecdsa-sha2-nistp256 public key from an uncompressed (x9.63) point.
    public static func p256PublicKey(x963: [UInt8]) -> [UInt8] {
        Wire.encode(Array("ecdsa-sha2-nistp256".utf8)) + Wire.encode(Array("nistp256".utf8)) + Wire.encode(x963)
    }

    /// ecdsa-sha2-nistp256 signature from a raw r‖s (64 bytes).
    public static func p256Signature(raw: [UInt8]) -> [UInt8] {
        precondition(raw.count == 64)
        let inner = Wire.encode(mpint(Array(raw[0..<32]))) + Wire.encode(mpint(Array(raw[32..<64])))
        return Wire.encode(Array("ecdsa-sha2-nistp256".utf8)) + Wire.encode(inner)
    }

    public static func ed25519PublicKey(raw: [UInt8]) -> [UInt8] {
        Wire.encode(Array("ssh-ed25519".utf8)) + Wire.encode(raw)
    }

    public static func ed25519Signature(raw: [UInt8]) -> [UInt8] {
        Wire.encode(Array("ssh-ed25519".utf8)) + Wire.encode(raw)
    }

    /// Unsigned big-endian bytes as an SSH mpint: no leading zeros, plus one if the top bit is set.
    public static func mpint(_ b: [UInt8]) -> [UInt8] {
        var v = Array(b.drop { $0 == 0 })
        if let f = v.first, f & 0x80 != 0 { v.insert(0, at: 0) }
        return v
    }

    /// One line for authorized_keys or a Git host's "add key" page.
    public static func publicLine(_ blob: [UInt8], comment: String) -> String {
        var w = Wire(blob)
        let type = w.string().map { String(decoding: $0, as: UTF8.self) } ?? "unknown"
        return type + " " + Data(blob).base64EncodedString() + (comment.isEmpty ? "" : " " + comment)
    }
}
