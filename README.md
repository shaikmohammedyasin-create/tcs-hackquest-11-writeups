# TCS HackQuest Season 11 — Sanitized CTF Write-Ups

A portfolio collection of Capture The Flag (CTF) security write-ups from **TCS HackQuest Season 11 (Round 1)** covering Web/API Exploitation, JWT Security, Cryptography, Reverse Engineering, Malware Deobfuscation, Network Forensics, Digital Forensics, and AI Agent Incident Response.

> **Responsible Disclosure & Sanitization Disclaimer**
>
> All submitted flags (`HQ11{REDACTED}`), candidate/reference IDs, session cookies, JWT tokens, private keys, email addresses, IP addresses, live challenge URLs/endpoints, and proprietary challenge binaries, archives, PCAPs, logs, and screenshots have been redacted or excluded from this repository. All write-ups are original technical summaries intended strictly for educational and defensive security learning.

---

## Challenge Summary

| # | Challenge | Security Category | Key Techniques & Tools | Write-Up |
|---:|---|---|---|---|
| 01 | **Birth of an Admin** | Web / API & JSON-RPC Security | HTTP `Link` header discovery, JSON-RPC 2.0 `system.listAllMethods`, broken admin authorization | [Read Write-Up](./writeups/01-birth-of-an-admin/README.md) |
| 02 | **Blank Signature** | Web / JWT Security | JWT `alg: none` signature bypass, `Cache-Control` bypass, DevTools / Python | [Read Write-Up](./writeups/02-blank-signature/README.md) |
| 03 | **Built Different** | Digital Forensics | JPEG `SOF0` (`0xFFC0`) height tampering, `SOS` Huffman MCU counting, Python | [Read Write-Up](./writeups/03-built-different/README.md) |
| 04 | **Cipher Spice** | Reverse Engineering | ELF64 `.symtab`/`.rodata` static analysis, bitwise `ROL`/`XOR` inversion, `objdump`, Python | [Read Write-Up](./writeups/04-cipher-spice/README.md) |
| 05 | **Click Bait** | Malware Analysis / Deobfuscation | ClickFix lure triage, PowerShell stager static analysis, split-key XOR decryption, Python | [Read Write-Up](./writeups/05-click-bait/README.md) |
| 06 | **Identity Leak** | Cryptography / PKI Forensics | X.509 v3 Netscape Comment OID (`2.16.840.1.113730.1.13`), ASN.1 DER `IA5String`, `openssl`, Python | [Read Write-Up](./writeups/06-identity-leak/README.md) |
| 07 | **Ink Doesn't Lie** | Cryptography / Forensics | Repeating-key XOR known-plaintext attack (KPA), HMAC-SHA256 JWT signature verification, Python | [Read Write-Up](./writeups/07-ink-doesnt-lie/README.md) |
| 08 | **Murphy's Echoes** | Network Forensics | PCAP triage, DNS `TXT` decoy filtering, covert IPv4 header channel (`ip_id`, `MF`, fragment offset), Scapy | [Read Write-Up](./writeups/08-murphys-echoes/README.md) |
| 09 | **Secret Kickoff** | Cryptography / Email Forensics | `.mbox` triage, normalized fractional alphabet scaling (`round(x * 26)`), Caesar cipher, Python | [Read Write-Up](./writeups/09-secret-kickoff/README.md) |
| 10 | **Spin Your Luck** | Web Exploitation | Client-side JavaScript inspection (`WHEEL_CONFIG`), runtime state tampering, Browser DevTools | [Read Write-Up](./writeups/10-spin-your-luck/README.md) |
| 11 | **The Forgotten Agent** | AI Agent Forensics / DFIR | Multi-stage log correlation (endpoint, DNS, AI gateway, trust boundary `TB-2`, Vault audit) | [Read Write-Up](./writeups/11-the-forgotten-agent/README.md) |

---

## Repository Structure

```text
tcs-hackquest-11-github/
├── .gitignore
├── README.md
└── writeups/
    ├── 01-birth-of-an-admin/README.md
    ├── 02-blank-signature/README.md
    ├── 03-built-different/README.md
    ├── 04-cipher-spice/README.md
    ├── 05-click-bait/README.md
    ├── 06-identity-leak/README.md
    ├── 07-ink-doesnt-lie/README.md
    ├── 08-murphys-echoes/README.md
    ├── 09-secret-kickoff/README.md
    ├── 10-spin-your-luck/README.md
    └── 11-the-forgotten-agent/README.md
```
