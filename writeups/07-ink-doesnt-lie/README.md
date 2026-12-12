# 07 — Ink Doesn't Lie

- **Challenge Name:** Ink Doesn't Lie
- **Security Category:** Cryptography / Forensics (XOR Known-Plaintext Attack & JWT HMAC Verification)
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

A cache export dump (`cache_export.txt`) contains 47 `KEY`/`VALUE` entries: 2 keyring records and 45 `session:*` records. Every record is wrapped in a `seal:v1:<base64>` envelope encrypted with a repeating XOR cipher. Several `svc-vault` session entries contain counterfeit/decoy flags (`HQ!!{...}`), while only one genuine session passes cryptographic verification.

The challenge chains two weaknesses:
1. **Repeating-Key XOR with Predictable Plaintext (CWE-327):** All 45 `session:*` entries begin with the deterministic Base64URL-encoded `HS256` JWT header (`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.`), enabling a trivial Known-Plaintext Attack (KPA) to recover the full repeating XOR key.
2. **Untrusted Data Without Signature Verification:** Relying on unverified JWT payloads would fall for the injected decoy records; verifying each token's HMAC-SHA256 signature against the decrypted keyring secret isolates the single authentic record.

---

## Investigation & Exploitation Methodology

### 1. Analyzing the Cache Export & Keyring Schema
Inspecting `cache_export.txt` reveals 47 records:
- `keyring:seal`: Exposes metadata showing `{"cipher":"xor","key_hex":"<TRUNCATED_PREFIX>..."}`
- `keyring:jwt-hs256`: Sealed JSON JWK record (`seal:v1:<base64>`)
- 45 `session:*` records: Sealed JWTs (`seal:v1:<base64>`)

### 2. Known-Plaintext Attack on `seal:v1:`
Every valid `HS256` JWT begins with `{"alg":"HS256","typ":"JWT"}`, whose Base64URL representation is 37 bytes long:

```text
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.
```

XORing the first 37 decoded bytes of any `session:*` ciphertext with this known 37-byte prefix reveals a **22-byte repeating XOR key** (verified by confirming the key repeats cleanly after byte 22 and matches the prefix shown in `keyring:seal`):

```python
import base64

known_prefix = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
sample_ct = base64.b64decode("<SAMPLE_SEALED_SESSION_B64>")

keystream = bytes(c ^ p for c, p in zip(sample_ct, known_prefix))
# Identify the repeating 22-byte period
xor_key = keystream[:22]
```

### 3. Decrypting the JWT Signing Key & Session Records
Applying the recovered 22-byte XOR key to `keyring:jwt-hs256` decrypts the symmetric HMAC-SHA256 JWK:

```json
{
  "kty": "oct",
  "alg": "HS256",
  "k": "<REDACTED_HMAC_SECRET>"
}
```

Next, decrypt all 45 `session:*` records and verify every JWT's HMAC-SHA256 signature using the Base64URL-decoded `k` secret:

```python
import base64
import hashlib
import hmac
import json

def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def verify_hs256(jwt_token: str, secret: bytes) -> bool:
    header_b64, payload_b64, sig_b64 = jwt_token.split(".")
    signing_input = f"{header_b64}.{payload_b64}".encode()
    expected_sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
    return hmac.compare_digest(expected_sig, b64url_decode(sig_b64))
```

### 4. Filtering Forged Decoys vs. Authentic Sessions
Evaluating all 45 decrypted JWTs against `verify_hs256`:
- **4 forged `svc-vault` sessions:** Failed HMAC-SHA256 verification and carried malformed decoy strings (`HQ!!{...}`).
- **41 authentic sessions:** Passed HMAC-SHA256 verification, including a single genuine `svc-vault` service session (`sub: "svc-vault"`, `role: "service"`) containing the valid flag: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

1. **Replace XOR Encryption with Authenticated Encryption (AEAD):** Secrets at rest (especially keyrings and session caches) must use AES-GCM or ChaCha20-Poly1305 with unique nonces/IVs—never repeating-key XOR, which collapses under known-plaintext attacks.
2. **Always Verify Token Signatures Before Parsing Claims:** Applications and forensic pipelines alike must verify cryptographic signatures before trusting any JWT payload fields.
3. **Separate Key Material from Cached Data:** Never store signing keys (`keyring:jwt-hs256`) inside the same cache export encrypted under a weak key alongside the tokens they sign.
