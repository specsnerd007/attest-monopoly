# Exposing the Attestation Monopoly

Owner-controlled device trust on Android. CS-GY 9223 Mobile Security (NYU Tandon, Fall 2026), Group 14: Debasmith Mandal, Andria Beselia, Gerald Mack.

## What this shows

Android phones can prove their boot state to a server using **hardware key attestation**: the phone's secure chip signs a certificate chain that says whether the bootloader is locked and which key the OS was signed with. Banks and other apps usually don't read that evidence themselves. They ask Google's **Play Integrity** for a verdict instead.

We took one Pixel 7 through all three boot states and compared the two:

| | Green (stock, locked) | Orange (stock, unlocked) | Yellow (GrapheneOS, relocked) |
|---|---|---|---|
| Hardware says | Verified, locked, Google's key | Unverified, unlocked, no key | SelfSigned, locked, GrapheneOS's published key |
| Security patch | Oct 2026 | Oct 2026 | Dec 2026 |
| Play Integrity | Basic, Device, Strong | Basic only | Basic only (no labels at all for our own app) |
| **Our server** | **ACCEPT** | **REJECT** | **ACCEPT** |

The yellow phone is locked, newer than the stock one, and the hardware proves it runs GrapheneOS. Play Integrity still treats it like the unlocked phone. Our server, using only standard key attestation and Google's own roots, tells them apart. The rejection is a policy choice, not a cryptographic limit.

Our server's policy is an example, not a proposed standard: it trusts the phone maker's key (green) and only third-party OS keys someone has vetted (yellow with GrapheneOS). With the trusted list emptied, the same yellow phone is rejected, so an owner-generated key is not trusted by default.

## Repo layout

```
server/     relying-party server (FastAPI), acts like the bank's backend
app/        Android client app (Kotlin), source only
scripts/    offline tools used on the captured chains
data/       raw evidence: cert chains, props, screenshots, live run json
```

## How the live flow works

1. App asks the server for a fresh random nonce (`GET /challenge`).
2. App makes a new key inside the StrongBox chip with the nonce as the attestation challenge. The chip returns a signed certificate chain.
3. App asks Google for a Play Integrity token with the same nonce.
4. App sends both to the server (`POST /attest`).
5. Server checks every signature up to a Google root, checks Google's revocation list, checks the nonce is ours and unused, checks the key was made by our app, then applies the policy. It also has Google decode the Play Integrity token and returns both verdicts side by side.

Sending the same request twice is rejected (nonce already used), so recorded attestations can't be replayed.

## Running the server

Portainer stack (`server/docker-compose.yml`), expects the files on the host at `/opt/attest-server/app/` and a Traefik `proxy` network. Change the host rule to your own domain.

For Play Integrity decoding you need your own Google Cloud project with the Play Integrity API enabled and a service account key at `/opt/attest-server/secrets/service-account.json`. Without it the server still works, it just skips Google's verdict.

Endpoints: `GET /challenge`, `POST /attest`, `POST /evaluate-pem` (score a saved chain, no freshness), `GET /runs`.

Set `DISABLE_ALLOWLIST=1` in the stack to empty the trusted OS key list (owner-key test).

## Building the app

Needs JDK 21, Android SDK (platform 35, build-tools 35), Gradle 8.11.

```bash
cd app
echo "sdk.dir=$HOME/Android/Sdk" > local.properties
gradle assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Set `serverUrl` and `cloudProjectNumber` at the top of `MainActivity.kt` to your own.

## Scripts

```bash
python3 scripts/parse_attest.py data/yellow/yellow_chain.pem      # dump everything in a chain
python3 scripts/policy.py data/green/green_chain.pem data/orange/orange_chain.pem data/yellow/yellow_chain.pem
./scripts/props.sh yellow                                          # save boot props over adb
```

Needs `pip install cryptography` (and `cbor2` for the provisioning record).

## Data

- `data/green`, `data/orange`, `data/yellow`: chains exported with KeyAttestation (`.pem` / `.p7b`), `adb getprop` output, KeyAttestation and Play Integrity Checker screenshots.
- `data/app-screenshots`: our app on the yellow phone (accept, accept without Play Integrity, replay reject, owner-key reject).
- `data/live-runs`: json the server saved for each live run, including the full chain and Google's decoded Play Integrity response.

## Tools and references

- KeyAttestation app: https://github.com/vvb2060/KeyAttestation
- Android key attestation: https://source.android.com/docs/security/features/keystore/attestation
- Play Integrity verdicts: https://developer.android.com/google/play/integrity/verdicts
- GrapheneOS attestation compatibility guide: https://grapheneos.org/articles/attestation-compatibility-guide
- Google attestation revocation list: https://android.googleapis.com/attestation/status
