"""Relying-party policy check on exported attestation chains (offline).

Usage: python3 policy.py green_chain.pem orange_chain.pem yellow_chain.pem
"""
import sys, hashlib, datetime
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from parse_attest import children, authlist, as_int, verify, OID, BOOTSTATE

# SHA-256 of Google attestation root public keys (SPKI) seen on this device
GOOGLE_ROOTS = {
    "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae": "Google RSA root (factory keybox)",
    "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec": "Key Attestation CA1 (RKP)",
}
# allowlisted third-party OS keys: GrapheneOS published verified boot key hash for Pixel 7
ALLOWED_OS_KEYS = {
    "3efe5392be3ac38afb894d13de639e521675e62571a8a9b3ef9fc8c44fd17fa1": "GrapheneOS (Pixel 7)",
}
MAX_PATCH_AGE_MONTHS = 12


def load_chain(path):
    certs = x509.load_pem_x509_certificates(open(path, "rb").read())
    issuers = {c.issuer for c in certs}
    by_subj = {c.subject: c for c in certs}
    chain = [next(c for c in certs if c.subject not in issuers)]
    while chain[-1].issuer != chain[-1].subject:
        chain.append(by_subj[chain[-1].issuer])
    return chain


def patch_age_months(yyyymm, today):
    return (today.year - yyyymm // 100) * 12 + (today.month - yyyymm % 100)


def evaluate(path, today):
    chain = load_chain(path)
    reasons = []
    for i, c in enumerate(chain):
        parent = chain[i + 1] if i + 1 < len(chain) else c
        if not verify(c, parent):
            return "REJECT", [f"bad signature on cert {i}"], {}
    spki = chain[-1].public_key().public_bytes(serialization.Encoding.DER,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    root = hashlib.sha256(spki).hexdigest()
    if root not in GOOGLE_ROOTS:
        return "REJECT", ["root is not a Google attestation root"], {}
    reasons.append(f"chain verifies to {GOOGLE_ROOTS[root]}")

    kd = children(children(chain[0].extensions.get_extension_for_oid(OID).value.value)[0][3])
    hw = authlist(kd[7][3])
    rot = hw["rootOfTrust"]
    facts = {"state": rot["verifiedBootState"], "locked": rot["deviceLocked"],
             "bootKey": rot["verifiedBootKey"], "patch": hw.get("osPatchLevel")}

    if not rot["deviceLocked"]:
        return "REJECT", reasons + ["bootloader unlocked: no boot key enforced, OS could be anything"], facts
    age = patch_age_months(hw["osPatchLevel"], today)
    if age > MAX_PATCH_AGE_MONTHS:
        return "REJECT", reasons + [f"security patch {hw['osPatchLevel']} is {age} months old"], facts

    if rot["verifiedBootState"] == "Verified":
        return "ACCEPT", reasons + ["locked, verified with the OEM key", f"patch age {age} months"], facts
    if rot["verifiedBootState"] == "SelfSigned":
        name = ALLOWED_OS_KEYS.get(rot["verifiedBootKey"])
        if name:
            return "ACCEPT", reasons + [f"locked, boot key is allowlisted: {name}", f"patch age {age} months"], facts
        return "REJECT", reasons + ["locked, but boot key is not on the allowlist (unknown or owner-generated key)"], facts
    return "REJECT", reasons + [f"verifiedBootState {rot['verifiedBootState']}"], facts


if __name__ == "__main__":
    today = datetime.date.today()
    for path in sys.argv[1:]:
        verdict, reasons, facts = evaluate(path, today)
        print(f"{path}: {verdict}")
        if facts:
            print(f"   state={facts['state']} locked={facts['locked']} patch={facts['patch']} bootKey={facts['bootKey'][:16]}...")
        for r in reasons:
            print(f"   - {r}")
