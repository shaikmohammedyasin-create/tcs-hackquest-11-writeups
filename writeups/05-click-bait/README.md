# 05 — Click Bait

- **Challenge Name:** Click Bait
- **Security Category:** Malware Analysis / Deobfuscation (ClickFix Lure & PowerShell Stager)
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

The challenge archive models a **ClickFix** social-engineering attack: a fake browser human-verification webpage tricks the victim into copying a malicious command to the clipboard and executing it via the Windows Run dialog (`Win+R`). Static analysis of the staged artifacts (`index.html`, `style.css`, `note.txt`, and `Verification_Tool.ps1`) exposes a multi-file split-key obfuscation technique where a PowerShell payload reconstructs an XOR decryption key from two separate files before decoding an embedded Base64 payload.

---

## Investigation & Exploitation Methodology

### 1. Analyzing the Lure & Stager Flow
Extracting the challenge archive yields four files:
- `index.html`: Simulates a fake "Verify you are human" interstitial page. Clicking the checkbox uses JavaScript to write a hidden PowerShell stager onto the user's clipboard and instructs them to press `Win+R`, `Ctrl+V`, and `Enter`.
- `note.txt`: Contextualizes the lure workflow.
- `style.css`: Styles the fake verification UI, while concealing a metadata comment on line 1.
- `Verification_Tool.ps1`: The staged PowerShell script fetched by the clipboard command.

### 2. Inspecting `Verification_Tool.ps1` and `style.css`
Static inspection of `Verification_Tool.ps1` (without executing it) reveals:
1. A Base64-encoded encrypted payload stored in `$encData`.
2. A Base64-encoded first key half (`$s6f`), which decodes to a 4-character hex prefix (`<KEY_PART_1>`).
3. Logic that reads `style.css`, parses the token following `x-content-hash:`, Base64-decodes it into `$p8` (`<KEY_PART_2>`), concatenates `$k4 = $p7 + $p8`, and passes `$encData` and `$k4` into a helper function `b7_x` implementing repeating-key XOR over the Base64-decoded payload bytes.

Checking line 1 of `style.css` reveals the second Base64 token:

```css
/* x-content-hash: <REDACTED_B64_KEY_PART_2> */
```

### 3. Safe Offline Decryption
Concatenating the two decoded halves reconstructs the full 8-character repeating XOR key (`<KEY_PART_1><KEY_PART_2>`). Decrypting `$encData` safely in Python (without executing untrusted PowerShell):

```python
import base64

enc_b64 = "<REDACTED_BASE64_PAYLOAD>"
key = (base64.b64decode("<KEY_PART_1_B64>") + base64.b64decode("<KEY_PART_2_B64>"))

cipher_bytes = base64.b64decode(enc_b64)
plain_bytes = bytes(b ^ key[i % len(key)] for i, b in enumerate(cipher_bytes))
print(plain_bytes.decode("utf-8", errors="replace"))
```

The decrypted second-stage script displays a fake progress bar followed by the flag in a comment: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

1. **Defending Against ClickFix Attacks:** Educate users never to paste unverified commands into `Win+R`, PowerShell, or terminals to pass "CAPTCHA" checks. Real browser verification never asks users to run local OS commands.
2. **Endpoint Hardening:** Restrict `powershell.exe` / `mshta.exe` execution for standard users via AppLocker or Windows Defender Application Control (WDAC), and monitor `explorer.exe` spawning PowerShell with `-EncodedCommand` or `iwr`/`irm` download cradles.
3. **Static Triage First:** Always analyze suspicious stagers statically in an isolated environment rather than executing them dynamically on a host workstation.
