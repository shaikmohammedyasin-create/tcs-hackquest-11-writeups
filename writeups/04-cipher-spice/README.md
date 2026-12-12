# 04 — Cipher Spice

- **Challenge Name:** Cipher Spice
- **Security Category:** Reverse Engineering / Custom Symmetric Transformation
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

The challenge provides an unstripped 64-bit Linux ELF binary (`cipherspice`) that prompts for an input string, passes each byte through a reversible bitwise transformation, and compares the result against a hardcoded 38-byte target array in `.rodata`. Because the transformation is completely deterministic and keyless (relying only on a fixed XOR constant and bit rotation), reversing the binary reveals the exact mathematical inverse and recovers the expected secret string without brute force.

---

## Investigation & Exploitation Methodology

### 1. Binary Triage & Symbol Discovery
Inspecting the ELF64 binary with `file`, `nm`, or `objdump` shows it is unstripped and preserves `.symtab` symbols:

```bash
file cipherspice
nm -n cipherspice | grep -E "TARGET_BYTES|rotate_left|spice_cipher|main"
objdump -d -M intel cipherspice
```

Key symbols identified in the binary:
- `TARGET_BYTES` (38 bytes stored in `.rodata`)
- `rotate_left`
- `spice_cipher`
- `main`

### 2. Reversing the Transformation Logic
Disassembling `spice_cipher` and `main` shows that every input byte `c` undergoes two operations before being compared byte-for-byte against `TARGET_BYTES`:
1. Bitwise XOR with the constant `0x5c`
2. 8-bit circular left rotation (`ROL`) by `1` bit

Expressed mathematically:

```text
encoded_byte = rotate_left(input_byte ^ 0x5c, 1)
```

### 3. Inverting the Cipher
Since both circular bit rotation and XOR are bijective on 8-bit bytes, the exact inverse for each byte `b` in `TARGET_BYTES` is an 8-bit circular right rotation (`ROR`) by `1` bit followed by XOR with `0x5c`:

```text
input_byte = rotate_right(encoded_byte, 1) ^ 0x5c
```

Python solver script:

```python
def rotate_right(val: int, bits: int = 1) -> int:
    return ((val >> bits) | (val << (8 - bits))) & 0xFF

# 38-byte array extracted from .rodata (TARGET_BYTES)
target_bytes = bytes.fromhex("<REDACTED_38_BYTE_HEX>")

decoded = bytes(rotate_right(b, 1) ^ 0x5c for b in target_bytes)
print(decoded.decode("ascii"))
```

Running the inverse transformation recovers the 38-character string accepted by the binary, which is the flag: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

- **Never Embed Secrets via Reversible Obfuscation:** Hardcoding secrets in client-side binaries behind custom XOR/rotation schemes provides zero cryptographic protection against static analysis.
- **Strip Symbols & Use Proper Verification Architecture:** Production binaries should never ship internal secrets at all; if client verification is required, validate credentials server-side or verify one-way cryptographic hashes/signatures rather than embedding recoverable plaintext equivalents.
