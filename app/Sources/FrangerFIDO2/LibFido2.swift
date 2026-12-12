import CFido2
import Foundation
import FrangerSecrets

/// `FIDOAuthenticator` over Yubico libfido2 (BSD-2-Clause, the library OpenSSH uses for `-sk` keys).
/// Talks USB HID directly: no root, no entitlements. Credentials are non-resident, so nothing is
/// stored on the key. Development links Homebrew's libfido2; a release vendors and pins it (PLAN §8).
///
/// Franger does its own verification of every assertion (FIDO.verify); this layer only moves bytes
/// and maps libfido2's errors to ones a person can act on.
public final class LibFido2Authenticator: FIDOAuthenticator {
    /// Seconds to wait for a touch before giving up.
    public var timeout: Int32 = 30

    public init() { fido_init(0) }

    /// The first connected FIDO device, if any (read-only; no touch).
    public static func connectedDevice() -> String? {
        fido_init(0)
        guard let list = fido_dev_info_new(8) else { return nil }
        var list_: OpaquePointer? = list
        defer { fido_dev_info_free(&list_, 8) }
        var n = 0
        guard fido_dev_info_manifest(list, 8, &n) == FIDO_OK, n > 0, let info = fido_dev_info_ptr(list, 0) else { return nil }
        return "\(String(cString: fido_dev_info_manufacturer_string(info))) \(String(cString: fido_dev_info_product_string(info)))"
    }

    func withDevice<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        guard let list = fido_dev_info_new(8) else { throw FIDO.FIDOError.device("out of memory") }
        var list_: OpaquePointer? = list
        defer { fido_dev_info_free(&list_, 8) }
        var n = 0
        try check(fido_dev_info_manifest(list, 8, &n))
        guard n > 0, let info = fido_dev_info_ptr(list, 0), let dev = fido_dev_new() else { throw FIDO.FIDOError.noDevice }
        var dev_: OpaquePointer? = dev
        defer { fido_dev_free(&dev_) }
        try check(fido_dev_open(dev, fido_dev_info_path(info)))
        defer { fido_dev_close(dev) }
        fido_dev_set_timeout(dev, timeout * 1000)
        return try body(dev)
    }

    public func makeCredential(rpID: String, clientDataHash: Data, userID: Data, userName: String, requireUV: Bool, pin: String?) throws -> (credentialID: Data, publicKey: Data) {
        try withDevice { dev in
            guard let cred = fido_cred_new() else { throw FIDO.FIDOError.device("out of memory") }
            var cred_: OpaquePointer? = cred
            defer { fido_cred_free(&cred_) }
            try check(fido_cred_set_type(cred, COSE_ES256))
            try clientDataHash.withUnsafeBytes { try check(fido_cred_set_clientdata_hash(cred, $0.baseAddress, $0.count)) }
            try check(fido_cred_set_rp(cred, rpID, "Franger"))
            try userID.withUnsafeBytes { try check(fido_cred_set_user(cred, $0.baseAddress, $0.count, userName, "Franger", nil)) }
            try check(fido_cred_set_extensions(cred, Int32(FIDO_EXT_HMAC_SECRET)))
            try check(fido_cred_set_rk(cred, FIDO_OPT_FALSE))
            if requireUV && pin == nil { try check(fido_cred_set_uv(cred, FIDO_OPT_TRUE)) }
            try check(fido_dev_make_cred(dev, cred, requireUV ? pin : nil))
            let attest = fido_cred_verify(cred) // self-consistency of the attestation; identity of the maker is not trusted
            if attest != FIDO_OK && attest != FIDO_ERR_INVALID_ARGUMENT { try check(attest) }
            guard fido_cred_pubkey_len(cred) == 64 else { throw FIDO.FIDOError.unsupported("ES256 credentials") }
            return (Data(bytes: fido_cred_id_ptr(cred), count: fido_cred_id_len(cred)),
                    Data(bytes: fido_cred_pubkey_ptr(cred), count: 64))
        }
    }

    public func getAssertion(rpID: String, clientDataHash: Data, allow: [Data], hmacSalt: Data, requireUV: Bool, pin: String?) throws -> FIDO.Assertion {
        try withDevice { dev in
            guard let a = fido_assert_new() else { throw FIDO.FIDOError.device("out of memory") }
            var a_: OpaquePointer? = a
            defer { fido_assert_free(&a_) }
            try clientDataHash.withUnsafeBytes { try check(fido_assert_set_clientdata_hash(a, $0.baseAddress, $0.count)) }
            try check(fido_assert_set_rp(a, rpID))
            for id in allow { try id.withUnsafeBytes { try check(fido_assert_allow_cred(a, $0.baseAddress, $0.count)) } }
            try check(fido_assert_set_extensions(a, Int32(FIDO_EXT_HMAC_SECRET)))
            try hmacSalt.withUnsafeBytes { try check(fido_assert_set_hmac_salt(a, $0.baseAddress, $0.count)) }
            try check(fido_assert_set_up(a, FIDO_OPT_TRUE))
            if requireUV && pin == nil { try check(fido_assert_set_uv(a, FIDO_OPT_TRUE)) }
            try check(fido_dev_get_assert(dev, a, requireUV ? pin : nil))
            guard fido_assert_count(a) == 1 else { throw FIDO.FIDOError.badAssertion("expected one assertion") }
            func data(_ p: UnsafePointer<UInt8>?, _ n: Int) -> Data { p.map { Data(bytes: $0, count: n) } ?? Data() }
            return FIDO.Assertion(credentialID: data(fido_assert_id_ptr(a, 0), fido_assert_id_len(a, 0)),
                                  authenticatorData: data(fido_assert_authdata_raw_ptr(a, 0), fido_assert_authdata_raw_len(a, 0)),
                                  signature: data(fido_assert_sig_ptr(a, 0), fido_assert_sig_len(a, 0)),
                                  hmacSecret: data(fido_assert_hmac_secret_ptr(a, 0), fido_assert_hmac_secret_len(a, 0)))
        }
    }

    func check(_ code: Int32) throws {
        switch code {
        case FIDO_OK: return
        case FIDO_ERR_NO_CREDENTIALS, FIDO_ERR_INVALID_CREDENTIAL: throw FIDO.FIDOError.notEnrolled
        case FIDO_ERR_OPERATION_DENIED, FIDO_ERR_KEEPALIVE_CANCEL: throw FIDO.FIDOError.cancelled
        case FIDO_ERR_ACTION_TIMEOUT, FIDO_ERR_USER_ACTION_TIMEOUT: throw FIDO.FIDOError.timeout
        case FIDO_ERR_PIN_REQUIRED, FIDO_ERR_PIN_NOT_SET: throw FIDO.FIDOError.pinRequired
        case FIDO_ERR_PIN_INVALID, FIDO_ERR_UV_INVALID: throw FIDO.FIDOError.pinInvalid
        case FIDO_ERR_PIN_BLOCKED, FIDO_ERR_PIN_AUTH_BLOCKED, FIDO_ERR_UV_BLOCKED: throw FIDO.FIDOError.pinBlocked
        case FIDO_ERR_UNSUPPORTED_EXTENSION: throw FIDO.FIDOError.unsupported("hmac-secret")
        case FIDO_ERR_UNSUPPORTED_OPTION: throw FIDO.FIDOError.unsupported("this option")
        default: throw FIDO.FIDOError.device(String(cString: fido_strerr(code)))
        }
    }
}
