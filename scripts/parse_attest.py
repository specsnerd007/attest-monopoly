import sys, hashlib, datetime
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
SECLEVEL = {0: "Software", 1: "TrustedEnvironment", 2: "StrongBox"}
BOOTSTATE = {0: "Verified", 1: "SelfSigned", 2: "Unverified", 3: "Failed"}
TAGS = {1: "purpose", 2: "algorithm", 3: "keySize", 10: "ecCurve", 503: "noAuthRequired",
        701: "creationDateTime", 702: "origin", 704: "rootOfTrust", 705: "osVersion",
        706: "osPatchLevel", 709: "attestationApplicationId", 710: "attestationIdBrand",
        711: "attestationIdDevice", 712: "attestationIdProduct", 716: "attestationIdManufacturer",
        717: "attestationIdModel", 718: "vendorPatchLevel", 719: "bootPatchLevel", 724: "moduleHash"}


def tlv(buf, i):
    # Minimal DER reader: returns (class, constructed, tag number, value bytes, next index)
    b = buf[i]; cls = b >> 6; cons = bool(b & 0x20); tag = b & 0x1F; i += 1
    if tag == 0x1F:
        tag = 0
        while True:
            c = buf[i]; i += 1; tag = (tag << 7) | (c & 0x7F)
            if not c & 0x80:
                break
    ln = buf[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7F; ln = int.from_bytes(buf[i:i + n], "big"); i += n
    return cls, cons, tag, buf[i:i + ln], i + ln


def children(buf):
    out, i = [], 0
    while i < len(buf):
        c = tlv(buf, i); out.append(c[:4]); i = c[4]
    return out


def as_int(v):
    return int.from_bytes(v, "big", signed=True)


def authlist(buf):
    res = {}
    for cls, cons, tag, val in children(buf):
        inner = children(val)[0]
        name = TAGS.get(tag, f"tag{tag}")
        if tag == 704:
            rot = children(inner[3])
            res[name] = {"verifiedBootKey": rot[0][3].hex(), "deviceLocked": rot[1][3] != b"\x00",
                         "verifiedBootState": BOOTSTATE.get(as_int(rot[2][3])),
                         "verifiedBootHash": rot[3][3].hex() if len(rot) > 3 else None}
        elif tag == 709:
            app = children(children(inner[3])[0][3])
            pkgs = [children(p[3])[0][3].decode() for p in children(app[0][3])]
            digests = [d[3].hex() for d in children(app[1][3])]
            res[name] = {"packages": pkgs, "signingCertDigests": digests}
        elif inner[2] in (2, 10):
            res[name] = as_int(inner[3])
        elif inner[2] == 4:
            v = inner[3]
            res[name] = v.decode() if v.isascii() and v.decode().isprintable() else v.hex()
        elif inner[2] == 17:
            res[name] = [as_int(x[3]) for x in children(inner[3])]
        else:
            res[name] = True if inner[2] == 5 else inner[3].hex()
    return res


def verify(child, parent):
    pk = parent.public_key()
    try:
        if isinstance(pk, ec.EllipticCurvePublicKey):
            pk.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        else:
            pk.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        return True
    except Exception:
        return False


if __name__ == "__main__":
    certs = x509.load_pem_x509_certificates(open(sys.argv[1], "rb").read())
    # Reorder leaf -> root by following issuer links (export order is not guaranteed)
    issuers = {c.issuer for c in certs}
    leaf = next(c for c in certs if c.subject not in issuers)
    by_subj = {c.subject: c for c in certs}
    chain = [leaf]
    while chain[-1].issuer != chain[-1].subject:
        chain.append(by_subj[chain[-1].issuer])

    now = datetime.datetime.now(datetime.timezone.utc)
    print("== Chain (leaf -> root) ==")
    for i, c in enumerate(chain):
        parent = chain[i + 1] if i + 1 < len(chain) else c
        print(f"[{i}] {c.subject.rfc4514_string()}")
        print(f"     valid {c.not_valid_before_utc.date()} .. {c.not_valid_after_utc.date()}"
              f"{'  (EXPIRED)' if c.not_valid_after_utc < now else ''}  sig ok: {verify(c, parent)}")
    root = chain[-1]
    spki = root.public_key().public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).Encoding.DER,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["x"]).PublicFormat.SubjectPublicKeyInfo)
    print(f"Root public key SHA-256: {hashlib.sha256(spki).hexdigest()}")

    for i, c in enumerate(chain):
        try:
            ext = c.extensions.get_extension_for_oid(OID).value.value
        except x509.ExtensionNotFound:
            continue
        kd = children(children(ext)[0][3])
        print(f"\n== Attestation extension in [{i}] {c.subject.rfc4514_string()} ==")
        print("attestationVersion:", as_int(kd[0][3]))
        print("attestationSecurityLevel:", SECLEVEL.get(as_int(kd[1][3])))
        print("keymintVersion:", as_int(kd[2][3]))
        print("keymintSecurityLevel:", SECLEVEL.get(as_int(kd[3][3])))
        ch = kd[4][3]
        print("attestationChallenge:", ch.decode() if ch.isascii() and ch.decode().isprintable() else ch.hex())
        print("softwareEnforced:", authlist(kd[6][3]))
        print("hardwareEnforced:", authlist(kd[7][3]))
