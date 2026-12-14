import base64, datetime, hashlib, json, os, secrets, time, urllib.request
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from fastapi import FastAPI
from pydantic import BaseModel

# settings, can be changed from the stack env vars
APP_PACKAGE = os.environ.get("APP_PACKAGE", "dev.spex.attest")
SERVICE_ACCOUNT_FILE = os.environ.get("SERVICE_ACCOUNT_FILE", "/secrets/service-account.json")
RUNS_DIR = Path(os.environ.get("RUNS_DIR", "/data/runs"))
NONCE_TTL = 300  # nonce dies after 5 min
MAX_PATCH_AGE_MONTHS = 12

# hashes of googles root public keys, chain has to end at one of these
# old rsa one (factory keys) + new rkp one, our pixel used both
GOOGLE_ROOTS = {
    "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae": "Google hardware attestation RSA root",
    "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec": "Key Attestation CA1 (RKP)",
}
# os signing keys we trust for yellow state (grapheneos published hashes)
ALLOWED_OS_KEYS = {
    "3efe5392be3ac38afb894d13de639e521675e62571a8a9b3ef9fc8c44fd17fa1": "GrapheneOS (Pixel 7)",
    "bc1c0dd95664604382bb888412026422742eb333071ea0b2d19036217d49182f": "GrapheneOS (Pixel 7 Pro)",
    "508d75dea10c5cbc3e7632260fc0b59f6055a8a49dd84e693b6d8899edbb01e4": "GrapheneOS (Pixel 7a)",
}
# for the owner key test, empties the list so yellow gets rejected
if os.environ.get("DISABLE_ALLOWLIST") == "1":
    ALLOWED_OS_KEYS = {}

# oid of the attestation extension inside the leaf cert
ATTEST_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17")
# oid where google writes its provisioning info (rkp)
RKP_OID = "1.3.6.1.4.1.11129.2.1.30"
SECLEVEL = {0: "Software", 1: "TrustedEnvironment", 2: "StrongBox"}
BOOTSTATE = {0: "Verified", 1: "SelfSigned", 2: "Unverified", 3: "Failed"}

app = FastAPI(title="Owner-controlled attestation relying party")
nonces: dict[str, float] = {}  # nonce -> time we gave it out
_revocations = {"fetched": 0.0, "entries": {}}


def tlv(buf, i):
    # reads one asn.1 der item, gives back its tag, its bytes and where the next item starts
    # wrote our own small reader since the extension has weird high tag numbers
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


# splits a der blob into all the items inside it
def children(buf):
    out, i = [], 0
    while i < len(buf):
        c = tlv(buf, i); out.append(c[:4]); i = c[4]
    return out


def as_int(v):
    return int.from_bytes(v, "big", signed=True)


# goes through the authorization list and pulls out the fields we care about
# tag numbers come from the android key attestation docs
def parse_authlist(buf):
    res = {}
    for _, _, tag, val in children(buf):
        inner = children(val)[0]
        # 704 = root of trust: boot key, locked or not, boot state
        if tag == 704:
            rot = children(inner[3])
            res["rootOfTrust"] = {
                "verifiedBootKey": rot[0][3].hex(),
                "deviceLocked": rot[1][3] != b"\x00",
                "verifiedBootState": BOOTSTATE.get(as_int(rot[2][3])),
                "verifiedBootHash": rot[3][3].hex() if len(rot) > 3 else None,
            }
        # 709 = which app made the key (package name + signing cert)
        elif tag == 709:
            app_id = children(children(inner[3])[0][3])
            res["attestationApplicationId"] = {
                "packages": [children(p[3])[0][3].decode() for p in children(app_id[0][3])],
                "signingCertDigests": [d[3].hex() for d in children(app_id[1][3])],
            }
        # os version and patch levels
        elif tag in (705, 706, 718, 719):
            res[{705: "osVersion", 706: "osPatchLevel", 718: "vendorPatchLevel", 719: "bootPatchLevel"}[tag]] = as_int(inner[3])
        # device ids like brand and model
        elif tag in (710, 711, 712, 716, 717):
            res[{710: "brand", 711: "device", 712: "product", 716: "manufacturer", 717: "model"}[tag]] = inner[3].decode(errors="replace")
    return res


# opens the attestation extension in the leaf cert
# kd[6] is what android says, kd[7] is what the secure hardware says
def parse_key_description(cert):
    kd = children(children(cert.extensions.get_extension_for_oid(ATTEST_OID).value.value)[0][3])
    return {
        "attestationVersion": as_int(kd[0][3]),
        "securityLevel": SECLEVEL.get(as_int(kd[1][3])),
        "challenge": kd[4][3],
        "softwareEnforced": parse_authlist(kd[6][3]),
        "hardwareEnforced": parse_authlist(kd[7][3]),
    }


# checks parent cert really signed the child cert (ec or rsa)
def sig_ok(child, parent):
    pk = parent.public_key()
    try:
        if isinstance(pk, ec.EllipticCurvePublicKey):
            pk.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        else:
            pk.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        return True
    except Exception:
        return False


# puts certs in order leaf -> root, apps dont always send them in order
def order_chain(certs):
    issuers = {c.issuer for c in certs}
    by_subj = {c.subject: c for c in certs}
    chain = [next(c for c in certs if c.subject not in issuers)]
    while chain[-1].issuer != chain[-1].subject:
        chain.append(by_subj[chain[-1].issuer])
    return chain


# googles list of revoked attestation certs, cached for an hour
def revocation_entries():
    if time.time() - _revocations["fetched"] > 3600:
        with urllib.request.urlopen("https://android.googleapis.com/attestation/status", timeout=10) as r:
            _revocations["entries"] = json.load(r).get("entries", {})
        _revocations["fetched"] = time.time()
    return _revocations["entries"]


# reads what googles provisioning server wrote about the device (like "yellow")
def rkp_record(chain):
    for c in chain:
        for e in c.extensions:
            if e.oid.dotted_string == RKP_OID:
                try:
                    import cbor2
                    return cbor2.loads(e.value.value)
                except Exception:
                    return e.value.value.hex()
    return None


# main check, this is basically what a bank server would do with the chain
# returns ACCEPT/REJECT plus the list of reasons
def evaluate_chain(der_list, expected_challenge, check_revocation=True):
    chain = order_chain([x509.load_der_x509_certificate(d) for d in der_list])
    steps, facts = [], {}

    # 1. every signature has to check out up to the root
    for i, c in enumerate(chain):
        if not sig_ok(c, chain[i + 1] if i + 1 < len(chain) else c):
            return "REJECT", steps + [f"signature on cert {i} does not verify"], facts, chain
    # 2. root has to be one of googles real roots
    spki = chain[-1].public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    root = hashlib.sha256(spki).hexdigest()
    if root not in GOOGLE_ROOTS:
        return "REJECT", steps + ["chain does not end at a Google attestation root"], facts, chain
    steps.append(f"chain of {len(chain)} certs verifies to {GOOGLE_ROOTS[root]}")

    # 3. none of the certs can be revoked
    if check_revocation:
        revoked = [format(c.serial_number, "x") for c in chain if format(c.serial_number, "x") in revocation_entries()]
        if revoked:
            return "REJECT", steps + [f"revoked cert serials: {revoked}"], facts, chain
        steps.append("no cert on Google's revocation list")

    # read the hardware signed facts from the leaf cert
    kd = parse_key_description(chain[0])
    hw, sw = kd["hardwareEnforced"], kd["softwareEnforced"]
    rot = hw["rootOfTrust"]
    # friendly name for the boot key so the app can show it
    key = rot["verifiedBootKey"]
    if set(key) <= {"0"}:
        key_name = "None (unlocked)"
    elif rot["verifiedBootState"] == "Verified":
        key_name = "Phone maker (OEM)"
    else:
        key_name = ALLOWED_OS_KEYS.get(key, "Not on trusted list")
    facts = {
        "osKeyName": key_name,
        "securityLevel": kd["securityLevel"],
        "verifiedBootState": rot["verifiedBootState"],
        "deviceLocked": rot["deviceLocked"],
        "verifiedBootKey": rot["verifiedBootKey"],
        "verifiedBootHash": rot["verifiedBootHash"],
        "osVersion": hw.get("osVersion"),
        "osPatchLevel": hw.get("osPatchLevel"),
        "vendorPatchLevel": hw.get("vendorPatchLevel"),
        "device": {k: hw.get(k) for k in ("brand", "device", "manufacturer", "model")},
        "app": sw.get("attestationApplicationId"),
        "rkpRecord": rkp_record(chain),
    }

    # 4. our nonce has to be inside the cert (proves its fresh) and our app has to have made the key
    #    skipped for old captured chains since they dont have our nonce
    if expected_challenge is not None:
        if kd["challenge"] != expected_challenge:
            return "REJECT", steps + ["attestation challenge does not match the nonce we issued"], facts, chain
        steps.append("attestation challenge matches our fresh nonce")
        pkgs = (sw.get("attestationApplicationId") or {}).get("packages", [])
        if APP_PACKAGE not in pkgs:
            return "REJECT", steps + [f"key was not generated by {APP_PACKAGE}"], facts, chain
        steps.append(f"key generated by our app ({APP_PACKAGE})")

    # 5. unlocked bootloader = anything could be running, reject (orange)
    if not rot["deviceLocked"]:
        return "REJECT", steps + ["bootloader unlocked: no boot key enforced, OS could be anything"], facts, chain
    # 6. security patch cant be older than a year
    today = datetime.date.today()
    patch = hw.get("osPatchLevel", 0)
    age = (today.year - patch // 100) * 12 + (today.month - patch % 100)
    if age > MAX_PATCH_AGE_MONTHS:
        return "REJECT", steps + [f"security patch {patch} is {age} months old"], facts, chain

    # 7. green = locked with the phone makers key, accept
    if rot["verifiedBootState"] == "Verified":
        return "ACCEPT", steps + ["locked, OS verified with the OEM key", f"patch {patch} ({age} months old)"], facts, chain
    # yellow = locked with a different key, only accept if we trust that key
    if rot["verifiedBootState"] == "SelfSigned":
        name = ALLOWED_OS_KEYS.get(rot["verifiedBootKey"])
        if name:
            return "ACCEPT", steps + [f"locked, OS boot key is on our vetted list: {name}", f"patch {patch} ({age} months old)"], facts, chain
        return "REJECT", steps + ["locked, but OS boot key is not on our vetted list (unknown or owner-generated key)"], facts, chain
    return "REJECT", steps + [f"verifiedBootState is {rot['verifiedBootState']}"], facts, chain


# sends the play integrity token to google to decrypt, we cant read it ourselves
# needs the service account key from the cloud project
def decode_play_integrity(token):
    if not token:
        return {"skipped": "no Play Integrity token sent"}
    if not Path(SERVICE_ACCOUNT_FILE).exists():
        return {"skipped": f"no service account file at {SERVICE_ACCOUNT_FILE}"}
    from google.auth.transport.requests import AuthorizedSession
    from google.oauth2 import service_account
    creds = service_account.Credentials.from_service_account_file(
        SERVICE_ACCOUNT_FILE, scopes=["https://www.googleapis.com/auth/playintegrity"])
    r = AuthorizedSession(creds).post(
        f"https://playintegrity.googleapis.com/v1/{APP_PACKAGE}:decodeIntegrityToken",
        json={"integrityToken": token}, timeout=15)
    return r.json() if r.ok else {"error": r.status_code, "body": r.text}


# what the app sends us
class AttestRequest(BaseModel):
    nonce: str
    chain: list[str]
    integrity_token: str | None = None


# step 1: app asks for a nonce, we make a random one and remember it
@app.get("/challenge")
def challenge():
    now = time.time()
    # throw away old nonces
    for n, t in list(nonces.items()):
        if now - t > NONCE_TTL:
            del nonces[n]
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    nonces[nonce] = now
    return {"nonce": nonce, "expires_in": NONCE_TTL}


# step 2: app sends the cert chain (+ play integrity token), we decide
@app.post("/attest")
def attest(req: AttestRequest):
    # pop so each nonce works only once, sending the same request again = replay = reject
    issued = nonces.pop(req.nonce, None)
    if issued is None or time.time() - issued > NONCE_TTL:
        result = {"our_verdict": "REJECT", "reasons": ["nonce unknown, expired or already used (replay)"]}
    else:
        challenge_bytes = base64.urlsafe_b64decode(req.nonce + "=" * (-len(req.nonce) % 4))
        verdict, reasons, facts, chain = evaluate_chain(
            [base64.b64decode(c) for c in req.chain], challenge_bytes)
        # get googles verdict too so we can show both side by side
        pi = decode_play_integrity(req.integrity_token)
        payload = pi.get("tokenPayloadExternal", {})
        pi_nonce = payload.get("requestDetails", {}).get("nonce")
        result = {
            "our_verdict": verdict,
            "reasons": reasons,
            "attestation": facts,
            "play_integrity_verdict": payload.get("deviceIntegrity", {}).get("deviceRecognitionVerdict", [])
                or (["NO LABELS (fails every integrity level)"] if payload else []),
            # google adds "=" padding to the nonce so strip it before comparing
            "play_integrity_nonce_matches": (pi_nonce.rstrip("=") == req.nonce.rstrip("=")) if pi_nonce else None,
            "play_integrity_raw": pi,
            "chain_pem": [c.public_bytes(serialization.Encoding.PEM).decode() for c in chain],
        }
    # save every run as json so we have proof for the report
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    (RUNS_DIR / f"{stamp}-{result['our_verdict'].lower()}.json").write_text(json.dumps(result, indent=2, default=str))
    return result


class PemRequest(BaseModel):
    label: str
    pem: str


# checks the chains we captured earlier (green/orange) since those states are gone now
# no nonce here so it cant prove freshness
@app.post("/evaluate-pem")
def evaluate_pem(req: PemRequest):
    certs = x509.load_pem_x509_certificates(req.pem.encode())
    ders = [c.public_bytes(serialization.Encoding.DER) for c in certs]
    verdict, reasons, facts, _ = evaluate_chain(ders, None)
    return {"label": req.label, "our_verdict": verdict, "reasons": reasons, "attestation": facts}


# list of saved runs
@app.get("/runs")
def runs():
    return sorted(p.name for p in RUNS_DIR.glob("*.json")) if RUNS_DIR.exists() else []
