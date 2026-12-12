# 08 — Murphy's Echoes

- **Challenge Name:** Murphy's Echoes
- **Security Category:** Network Forensics / PCAP Analysis (Covert IPv4 Header Channel)
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

A 559-packet PCAP capture (`capture.pcap`) contains heavy DNS `TXT` traffic alongside ICMP Echo traffic between two internal hosts (`<src_ip>` and `<dst_ip>`). While automated telemetry messages claim outbound payload inspection and DNS inspection are active, **IPv4 header inspection is disabled**, and the link routinely sees fragmented traffic (`mtu=420`).

An attacker exploits this monitoring blind spot by staging a noisy DNS `TXT` decoy flood while exfiltrating data covertly inside anomalous **IPv4 header fields (`ip_id`, `MF` flag, and `fragment_offset`)** of seemingly benign ICMP Echo Request keepalive packets.

---

## Investigation & Exploitation Methodology

### 1. PCAP Triage & Protocol Breakdown
Inspecting `capture.pcap` with `tshark` / `scapy` shows 559 packets total:
- **484 UDP packets:**
  - 2 status telemetry packets (`<src_ip>:5000 -> <dst_ip>:5001`) reporting `outbound payload inspection: ON`, `dns inspection: ON (queue depth rising)`, **`header inspection: OFF`**, and `mtu=420`.
  - 482 DNS `TXT` query/response packets targeting `*.tesseract.relay` acting as decoy noise (one packet hints that "echoes" carry the actual secret).
- **75 ICMP packets (`<src_ip> <-> <dst_ip>`):**
  - 10 normal keepalive Echo Requests/Replies (`flags/frag = 0x0000`, sequential ICMP `seq`, payload `TESSERACT-RELAY-7 LINK KEEPALIVE`).
  - **65 anomalous outbound ICMP Echo Requests** carrying the exact same benign keepalive payload.

### 2. Identifying the IPv4 Header Covert Channel
Inspecting the IPv4 headers of the 65 anomalous ICMP Echo Requests reveals four anomalies that distinguish them from real keepalives:
1. The **More Fragments (`MF`)** bit is set (`0x2000`).
2. Non-zero **13-bit Fragment Offset** values (`0x20`–`0x7d`, all within printable ASCII range!).
3. Randomized ICMP sequence numbers.
4. Structured **IP Identification (`ip_id`)** values grouped into three contiguous streams:
   - Stream 1: `0x4c00`–`0x4c0f` (16 packets)
   - Stream 2: `0x4d00`–`0x4d25` (38 packets)
   - Stream 3: `0x4e00`–`0x4e0a` (11 packets)

### 3. Reassembling the Exfiltrated Stream
Extracting `(ip.id, ip.frag_offset)` from every ICMP Echo Request where `MF == 1` (or `frag_offset > 0`), sorting by `ip_id`, and converting each 13-bit fragment offset (`flags_frag & 0x1fff`) to an ASCII character:

```python
from scapy.all import ICMP, IP, rdpcap

packets = rdpcap("capture.pcap")
extracted = []

for pkt in packets:
    if pkt.haslayer(IP) and pkt.haslayer(ICMP) and pkt[ICMP].type == 8:
        ip = pkt[IP]
        if ip.flags.MF or ip.frag > 0:
            # In Scapy, ip.frag is already in 8-byte units; raw 13-bit field holds ASCII code
            raw_ff = int.from_bytes(bytes(ip)[6:8], "big")
            ascii_val = raw_ff & 0x1FFF
            extracted.append((ip.id, chr(ascii_val)))

extracted.sort(key=lambda item: item[0])

for prefix in (0x4C, 0x4D, 0x4E):
    stream = "".join(ch for ip_id, ch in extracted if (ip_id >> 8) == prefix)
    print(f"0x{prefix:02x}: {stream}")
```

Output breakdown:
- `0x4c` stream (16 bytes): random noise prefix
- `0x4d` stream (38 bytes): `HQ11{REDACTED}`
- `0x4e` stream (11 bytes): random noise suffix

---

## Remediation & Security Takeaway

1. **Enable Protocol & Header Anomaly Detection:** Deep Packet Inspection (DPI) engines must validate IPv4 header integrity alongside payloads—flagging impossible fragmentation patterns (e.g., `MF=1` on tiny fixed-size ICMP keepalives, non-contiguous `ip_id` clusters, or unreassemblable fragment offsets).
2. **Restrict Outbound ICMP:** Egress filtering should drop or rate-limit unnecessary ICMP traffic from sensitive segments, and normalize/scrub IPv4 header fields at security boundaries.
