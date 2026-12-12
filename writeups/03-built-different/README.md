# 03 — Built Different

- **Challenge Name:** Built Different
- **Security Category:** Digital Forensics / Image File Structure (JPEG `SOF0` Dimension Tampering)
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

A JPEG image artifact appears visually complete at first glance, yet its actual encoded Minimum Coded Unit (MCU) bitstream contains more pixel rows than its header declares. By artificially lowering the image height recorded in the JPEG **Start of Frame (`SOF0`, `0xFFC0`)** marker—and matching EXIF metadata—standard image viewers stop rendering before the bottom portion of the image, concealing data hidden inside the cropped pixel rows.

---

## Investigation & Exploitation Methodology

### 1. Metadata & JPEG Marker Inspection
Inspecting the extracted JPEG file (`image.jpg`) with `exiftool` or a binary marker parser shows:
- Declared dimensions in `SOF0` (`0xFFC0`): `1024 × 1462` (`0x05B6` height)
- EXIF (`0xFFE1`) `ImageLength`: `1462`

### 2. Counting Encoded MCUs in the `SOS` Bitstream
In baseline JPEG (`SOF0`), pixel data is encoded in `8×8` (or `8×16` / `16×16` depending on chroma subsampling) blocks called Minimum Coded Units (MCUs). By parsing the Huffman-encoded entropy stream following the **Start of Scan (`SOS`, `0xFFDA`)** marker in Python (e.g., via `Pillow` or custom marker/MCU counting), we observe a mismatch between declared and actual encoded dimensions:
- For `1024 × 1462` with `8×8` blocks (`128` columns × `183` rows): expected `23,424` blocks/MCUs.
- Actual encoded bitstream contains **`24,576` blocks/MCUs**, which corresponds to `128 × 192` blocks = **`1024 × 1536` pixels**.

This proves 74 vertical pixels (`1536 - 1462 = 74`) are present in the compressed image stream but hidden by the `SOF0` height header.

### 3. Patching the `SOF0` Height Field
Locate the `0xFF 0xC0` (`SOF0`) marker in the JPEG binary. The `SOF0` payload layout is:
- 2 bytes: segment length
- 1 byte: precision (bits/sample)
- 2 bytes: **image height** (big-endian unsigned 16-bit integer)
- 2 bytes: image width (big-endian unsigned 16-bit integer)

Patching the height field from `1462` (`0x05B6`) to `1536` (`0x0600`) restores the full canvas:

```python
from pathlib import Path

data = bytearray(Path("image.jpg").read_bytes())

# Locate SOF0 marker (0xFF 0xC0)
idx = data.find(b"\xff\xc0")
if idx == -1:
    raise ValueError("SOF0 marker not found")

# Height sits at offset +5..+7 from 0xFFC0 (marker[2] + length[2] + precision[1])
old_height = int.from_bytes(data[idx + 5 : idx + 7], "big")
print(f"Original SOF0 height: {old_height}")

# Replace 1462 (0x05B6) with 1536 (0x0600)
data[idx + 5 : idx + 7] = (1536).to_bytes(2, "big")
Path("image_uncropped.jpg").write_bytes(data)
```

Opening `image_uncropped.jpg` reveals the previously hidden 74-pixel strip at the bottom containing the flag: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

- **Forensic & Content Moderation Context:** Relying solely on declared image dimensions (`SOF0` or EXIF tags) without validating the decoded entropy stream allows hidden payloads or visual steganography to survive casual previewing.
- **Sanitization in Production:** Image upload pipelines should fully decode and re-encode user-uploaded images (stripping arbitrary trailing data and normalizing frame headers to match decoded raster dimensions) to neutralize header-tampering and polyglot/steganographic tricks.
