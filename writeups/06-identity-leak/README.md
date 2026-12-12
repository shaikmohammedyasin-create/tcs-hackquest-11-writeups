# 06 — Identity Leak

- **Challenge Name:** Identity Leak
- **Security Category:** Cryptography / PKI & X.509 Certificate Forensics
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

The challenge provides a PEM-encoded X.509 certificate (`cert.pem`) and an associated private key (`key.pem`). While the standard certificate fields (Subject, Issuer, Validity, Subject Alternative Names) look routine, sensitive data is embedded inside a legacy **X.509 v3 extension** using ASN.1 DER encoding. Failing to audit custom or deprecated OID extensions before distributing public certificates can inadvertently leak internal metadata or secrets.

---

## Investigation & Exploitation Methodology

### 1. Inspecting Certificate Fields & X.509 v3 Extensions
Inspecting `cert.pem` with OpenSSL or Python's `cryptography` library lists the subject (`CN=auth.hackquest.local`) and all X.509 v3 extensions:

```bash
openssl x509 -in cert.pem -noout -text
```

Among the standard extensions (`Basic Constraints`, `Key Usage`, etc.), an unrecognized/legacy extension appears under OID **`2.16.840.1.113730.1.13`** (the legacy **Netscape Comment** OID).

### 2. Parsing the Raw ASN.1 DER Extension Value
Using Python's `cryptography.x509` to inspect the raw extension bytes for OID `2.16.840.1.113730.1.13`:

```python
import base64
from pathlib import Path
from cryptography import x509

cert = x509.load_pem_x509_certificate(Path("cert.pem").read_bytes())

for ext in cert.extensions:
    print(ext.oid.dotted_string, ext.oid._name, ext.value)
    if ext.oid.dotted_string == "2.16.840.1.113730.1.13":
        raw = ext.value.value  # ASN.1 DER-encoded IA5String
        # Tag 0x16 = IA5String, second byte = length (0x34 = 52 bytes)
        if raw[0] == 0x16:
            length = raw[1]
            b64_payload = raw[2 : 2 + length]
            print("Decoded:", base64.b64decode(b64_payload).decode("utf-8"))
```

### 3. ASN.1 DER & Base64 Decoding
Examining the raw DER bytes confirms:
- Byte `0`: `0x16` — ASN.1 universal tag for `IA5String`
- Byte `1`: `0x34` — payload length (`52` bytes)
- Bytes `2..53`: a Base64-encoded ASCII string (`<REDACTED_BASE64_STRING>`)

Stripping the 2-byte ASN.1 DER header (`\x16\x34`) and Base64-decoding the payload reveals the flag: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

1. **Audit X.509 Extensions Before Issuance:** Certificates are public artifacts transmitted during every TLS handshake. Automated CA issuance pipelines should enforce a strict allowlist of permitted X.509 v3 extension OIDs and strip legacy/comment fields such as `2.16.840.1.113730.1.13`.
2. **Never Store Secrets in Certificate Metadata:** Neither comments, SANs, nor custom OID extensions should ever hold credentials, internal tokens, or sensitive environment details.
