# 09 — Secret Kickoff

- **Challenge Name:** Secret Kickoff
- **Security Category:** Cryptography / Email Forensics (Custom Cipher & `.mbox` Analysis)
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

A player-specific mailbox archive (`secret-kickoff.mbox`) contains email correspondence discussing secret match locations encoded using a custom cipher. Recovering the plaintext location and submitting it to the challenge portal unlocks the flag. The challenge highlights classic **Security Through Obscurity (CWE-656)**: a bespoke multi-step encoding combining decimal normalization and a fixed Caesar shift offers no confidentiality once the encoding rules or hints are inferred.

---

## Investigation & Exploitation Methodology

### 1. Inspecting the `.mbox` Archive
Parsing `secret-kickoff.mbox` reveals three messages exchanged between two participants (`<player_a>` and `<player_b>`). The final email contains:
- A sequence of **21 three-decimal-place numbers** (`0.346`, `0.385`, `0.385`, `0.808`, ...)
- A trailing hint marker: `-E`

### 2. Inverting the Fractional Alphabet Scaling
Reading the accompanying conversational clues suggests scaling each normalized decimal across the 26-letter English alphabet (`round(x * 26)`) and mapping `1..26` to `A..Z`:

```python
nums = [
    0.346, 0.385, 0.385, 0.808, 0.308, 0.769, 0.885,
    0.231, 0.654, 0.231, 0.654, 0.808, 0.538, 0.731,
    0.385, 0.692, 0.385, 0.231, 0.346, 0.769, 0.077,
]

indices = [round(x * 26) for x in nums]
intermediate = "".join(chr(ord("A") + idx - 1) for idx in indices)
print("Intermediate:", intermediate)  # IJJUHTWFQFQUNSJRJFITB
```

### 3. Applying the Caesar Shift (`-E`)
The letter `E` is the 5th letter of the alphabet (`5`), so `-E` denotes a backward Caesar shift of `5`:

```python
shift = 5
plaintext = "".join(
    chr((ord(c) - ord("A") - shift) % 26 + ord("A"))
    for c in intermediate
)
print("Plaintext:", plaintext)
```

Applying `-5` to `IJJUHTWFQFQUNSJRJFITB` yields the four-word location string (`DEEP CORAL ALPINE MEADOW`). Submitting the decoded location on the challenge portal returns the verified flag: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

- **Avoid Homemade Ciphers ("Don't Roll Your Own Crypto"):** Substitution, scaling, and Caesar shifts are trivially reversible via frequency analysis, small keyspaces (`26` shifts), or contextual hints.
- **Use Standard Encryption for Sensitive Communications:** Protect sensitive data in transit and at rest using vetted protocols such as TLS, PGP/S-MIME, or standard AEAD ciphers (AES-GCM).
