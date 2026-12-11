# Independent oracle for the Dotenvx classic value format (docs/m0/dotenvx.md §1.1):
# ECIES secp256k1, IKM = ephemPub65 || sharedPoint65, HKDF-SHA256 (no salt/info, 32 bytes),
# AES-256-GCM with a 16-byte nonce, payload = ephemPub65 || nonce16 || tag16 || ct, "encrypted:" + base64.
# Pure-Python EC maths (test-only), so it shares no code with the Swift implementation.
import base64, json, os, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b: l = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else: l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def mul(k, pt):
    r = None
    while k:
        if k & 1: r = add(r, pt)
        pt = add(pt, pt); k >>= 1
    return r

def unc(pt): return b"\x04" + pt[0].to_bytes(32, "big") + pt[1].to_bytes(32, "big")
def comp(pt): return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")

def encrypt(pub_pt, plaintext, eph=None, nonce=None):
    eph = eph or (int.from_bytes(os.urandom(32), "big") % (N - 1) + 1)
    nonce = nonce or os.urandom(16)
    eph_pub = unc(mul(eph, G))
    shared = unc(mul(eph, pub_pt))
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=None).derive(eph_pub + shared)
    ct_tag = AESGCM(key).encrypt(nonce, plaintext, None)
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    return "encrypted:" + base64.b64encode(eph_pub + nonce + tag + ct).decode()

vectors = []
for i, value in enumerate(["hello world", "", "multi\nline\nvalue", "unicodé ✓ 🔑", "x" * 1000, "p@ss=w0rd'\"$(not run)"]):
    priv = int.from_bytes(os.urandom(32), "big") % (N - 1) + 1
    pub = mul(priv, G)
    vectors.append({"privateKey": priv.to_bytes(32, "big").hex(), "publicKey": comp(pub).hex(),
                    "plaintext": value, "ciphertext": encrypt(pub, value.encode())})
json.dump(vectors, sys.stdout, indent=1, ensure_ascii=False)
