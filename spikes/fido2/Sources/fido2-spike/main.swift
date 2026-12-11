// M0 FIDO2 hmac-secret spike (libfido2).
//
//   fido2-spike info      read-only: device + capabilities, no touch
//   fido2-spike enroll    create a non-resident ES256 credential with hmac-secret (1 touch)
//   fido2-spike test      derive the hmac-secret twice, wrap then unwrap a test secret (2 touches),
//                         verify assertion signatures and challenge binding
//
// Nothing is stored on the YubiKey (non-resident credential). The credential ID, public key and
// salt go to out/cred.json; none of them is secret on its own, but the derived key is never printed.

import CFido2
import CryptoKit
import Foundation

let rpID = "franger:m0-spike" // non-web RP IDs are fine for native use, cf. OpenSSH's "ssh:"
let outDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../out").standardized
let credFile = outDir.appendingPathComponent("cred.json")

func ok(_ label: String, _ detail: String = "") { print("  OK " + label + (detail.isEmpty ? "" : " — " + detail)) }
func fail(_ label: String, _ code: Int32) -> Never {
    print("  NO \(label) — \(String(cString: fido_strerr(code))) (\(code))"); exit(1)
}
func check(_ code: Int32, _ label: String) { if code != FIDO_OK { fail(label, code) } }
func random(_ n: Int) -> [UInt8] { (0..<n).map { _ in UInt8.random(in: 0...255) } }
func bytes(_ p: UnsafePointer<UInt8>?, _ n: Int) -> [UInt8] { p.map { Array(UnsafeBufferPointer(start: $0, count: n)) } ?? [] }

fido_init(0)

func openDevice() -> OpaquePointer {
    let list = fido_dev_info_new(8)!
    var n = 0
    check(fido_dev_info_manifest(list, 8, &n), "enumerate devices")
    guard n > 0 else { print("  NO FIDO device found — plug in the YubiKey"); exit(1) }
    let info = fido_dev_info_ptr(list, 0)!
    let path = String(cString: fido_dev_info_path(info))
    let dev = fido_dev_new()!
    check(fido_dev_open(dev, path), "open device")
    ok("opened", "\(String(cString: fido_dev_info_manufacturer_string(info))) \(String(cString: fido_dev_info_product_string(info)))")
    return dev
}

func info() {
    let dev = openDevice()
    let ci = fido_cbor_info_new()!
    check(fido_dev_get_cbor_info(dev, ci), "get info")
    let exts = (0..<fido_cbor_info_extensions_len(ci)).map { String(cString: fido_cbor_info_extensions_ptr(ci)[$0]!) }
    let names = fido_cbor_info_options_name_ptr(ci)!, vals = fido_cbor_info_options_value_ptr(ci)!
    let opts = (0..<fido_cbor_info_options_len(ci)).map { "\(String(cString: names[$0]!))=\(vals[$0])" }
    print("     extensions: \(exts.joined(separator: ", "))")
    print("     options:    \(opts.joined(separator: ", "))")
    exts.contains("hmac-secret") ? ok("hmac-secret supported") : print("  NO hmac-secret not supported")
    let pinSet = opts.contains("clientPin=true")
    print(pinSet ? "  OK FIDO2 PIN set — user verification (PIN) available"
                 : "  -- no FIDO2 PIN set — only user presence (touch) is possible; 'YubiKey + PIN' policies need a PIN")
    print("     unsigned process, no entitlements, no root: USB HID access works")
}

struct Cred: Codable { var credID: String; var publicKey: String; var salt: String }

func enroll() {
    let dev = openDevice()
    let cred = fido_cred_new()!
    var cdh = random(32), user = random(32)
    check(fido_cred_set_type(cred, COSE_ES256), "set type")
    check(fido_cred_set_clientdata_hash(cred, &cdh, 32), "set clientdata hash")
    check(fido_cred_set_rp(cred, rpID, "Franger M0 spike"), "set rp")
    check(fido_cred_set_user(cred, &user, 32, "franger-m0", "Franger M0", nil), "set user")
    check(fido_cred_set_extensions(cred, Int32(FIDO_EXT_HMAC_SECRET)), "set hmac-secret ext")
    check(fido_cred_set_rk(cred, FIDO_OPT_FALSE), "set non-resident")
    print("  .. touch the YubiKey to enrol")
    check(fido_dev_make_cred(dev, cred, nil), "make credential")
    let attest = fido_cred_verify(cred)
    print(attest == FIDO_OK ? "  OK attestation signature verifies" : "  -- attestation not verified (\(String(cString: fido_strerr(attest))))")
    // libfido2 has no getter for enabled extensions; `test` proves hmac-secret works on this credential.
    let c = Cred(credID: Data(bytes(fido_cred_id_ptr(cred), fido_cred_id_len(cred))).base64EncodedString(),
                 publicKey: Data(bytes(fido_cred_pubkey_ptr(cred), fido_cred_pubkey_len(cred))).base64EncodedString(),
                 salt: Data(random(32)).base64EncodedString())
    try! FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)
    try! JSONEncoder().encode(c).write(to: credFile)
    ok("non-resident credential created", "nothing stored on the key; id \(fido_cred_id_len(cred)) bytes → out/cred.json")
}

/// One assertion with hmac-secret. Returns the 32-byte secret; verifies signature, flags and challenge binding.
func derive(_ dev: OpaquePointer, _ c: Cred, label: String) -> [UInt8] {
    var id = [UInt8](Data(base64Encoded: c.credID)!), salt = [UInt8](Data(base64Encoded: c.salt)!)
    var pkBytes = [UInt8](Data(base64Encoded: c.publicKey)!)
    var challenge = random(32)
    let a = fido_assert_new()!
    check(fido_assert_set_clientdata_hash(a, &challenge, 32), "set challenge")
    check(fido_assert_set_rp(a, rpID), "set rp")
    check(fido_assert_allow_cred(a, &id, id.count), "allow cred")
    check(fido_assert_set_extensions(a, Int32(FIDO_EXT_HMAC_SECRET)), "set ext")
    check(fido_assert_set_hmac_salt(a, &salt, salt.count), "set salt")
    check(fido_assert_set_up(a, FIDO_OPT_TRUE), "require user presence")
    print("  .. touch the YubiKey (\(label))")
    check(fido_dev_get_assert(dev, a, nil), "get assertion")

    let pk = es256_pk_new()!
    check(es256_pk_from_ptr(pk, &pkBytes, pkBytes.count), "load public key")
    check(fido_assert_verify(a, 0, COSE_ES256, UnsafeRawPointer(pk)), "verify assertion signature")
    let flags = fido_assert_flags(a, 0)
    ok("assertion verified", "UP=\(flags & 0x01 != 0) UV=\(flags & 0x04 != 0) signCount=\(fido_assert_sigcount(a, 0))")

    // Challenge binding: the same signature must NOT verify against a different challenge.
    var other = random(32)
    check(fido_assert_set_clientdata_hash(a, &other, 32), "swap challenge")
    let replay = fido_assert_verify(a, 0, COSE_ES256, UnsafeRawPointer(pk))
    replay != FIDO_OK ? ok("signature rejected for a different challenge (no replay)") : print("  NO signature verified for a different challenge!")

    return bytes(fido_assert_hmac_secret_ptr(a, 0), fido_assert_hmac_secret_len(a, 0))
}

func kek(_ secret: [UInt8]) -> SymmetricKey {
    HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: Data("franger-fido2-wrap-v0".utf8),
                           info: Data(rpID.utf8), outputByteCount: 32)
}

func test() {
    guard let data = try? Data(contentsOf: credFile), let c = try? JSONDecoder().decode(Cred.self, from: data) else {
        print("  NO no credential — run `enroll` first"); exit(1)
    }
    let dev = openDevice()
    let s1 = derive(dev, c, label: "1 of 2: wrap")
    guard s1.count == 32 else { print("  NO hmac-secret missing from assertion"); exit(1) }
    let payload = Data(random(32)) // stand-in for a project's dotenv private key
    let sealed = try! AES.GCM.seal(payload, using: kek(s1)).combined!
    ok("wrapped a 32-byte secret with a key derived from hmac-secret")

    let s2 = derive(dev, c, label: "2 of 2: unwrap")
    s1 == s2 ? ok("hmac-secret is deterministic for the same credential + salt") : print("  NO hmac-secret changed between assertions")
    do {
        let back = try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: kek(s2))
        back == payload ? ok("unwrapped — secret recovered intact") : print("  NO unwrapped value differs")
    } catch { print("  NO unwrap failed: \(error)") }
}

switch CommandLine.arguments.dropFirst().first ?? "info" {
case "info": info()
case "enroll": enroll()
case "test": test()
default: print("usage: fido2-spike [info|enroll|test]"); exit(2)
}
