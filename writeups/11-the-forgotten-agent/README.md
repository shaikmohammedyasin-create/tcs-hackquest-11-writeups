# 11 — The Forgotten Agent

- **Challenge Name:** The Forgotten Agent
- **Security Category:** AI Agent Forensics / Incident Response & Threat Hunting (DFIR)
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

A multi-folder incident response dataset (`01_endpoint` through `05_identity`) captures a real-world-style compromise chain targeting an enterprise AI platform. An attacker compromises a developer workstation via a malicious installer lure, exfiltrates plaintext legacy credentials from a `.env` file, and uses them to invoke an undocumented, un-decommissioned legacy AI agent. That agent shares an over-privileged execution identity capable of crossing a restricted trust boundary to read production secrets from HashiCorp Vault.

The challenge requires reconstructing four forensic artifacts into the composite flag format `HQ11{<initial_pid>:<agent_id>:<trust_boundary>:<secret_value>}`.

---

## Investigation & Exploitation Methodology

### 1. Endpoint Compromise & Initial Malicious PID (`01_endpoint`)
Correlating `browser_history.json`, `browser_downloads.json`, and `process_events.jsonl` for workstation `DEVWS-0142`:
- At `2024-03-15T09:21:38Z`, the developer visits a ClickFix-style lure URL and downloads `msupdate_check.msi` from a malicious domain.
- At `2024-03-15T09:21:45.381204Z`, `chrome.exe` spawns an unsigned `powershell.exe` (**`pid: 41741`**, `ppid: 7488`) with `-EncodedCommand` to install `msupdate_check.msi`, spawn `msupdate_check.exe` (`pid: 9103`), and exfiltrate workstation files via `certutil.exe`.
- Inspecting `recovered_dotenv_maya.txt` reveals plaintext legacy gateway credentials (`LEGACY_GW_ENDPOINT` and `LEGACY_GW_TOKEN=<REDACTED_GW_TOKEN>`) left on disk for compatibility with a legacy agent.

### 2. Identifying the Forgotten AI Agent (`02_network` & `03_ai_platform`)
- `02_network/dns_queries.log` resolves the malware download domain to `<attacker_ip>`.
- `03_ai_platform/deployment_manifests/` contains active deployment manifests only for `ag-01`, `ag-02`, `ag-04`, and `ag-05`—confirming **`AG-03`** (`retrieval-assistant-v1`) is the forgotten, ungoverned legacy agent.
- `02_network/gateway_access.log`, `agent_run_history.jsonl`, and `model_gateway_traces.jsonl` record an external request from `<attacker_ip>` at `2024-03-15T11:47:23Z` authenticating with the stolen static token to invoke **`AG-03`** (`run_id: run-7f2a`).

### 3. Tracing the Crossed Trust Boundary (`03_ai_platform` & `04_threat_model`)
- `04_threat_model/trust_boundary_legend.txt` documents that `AG-03` runs under the shared identity `svc-tool-worker-shared`, which retains unrestricted access across **`TB-2`** (`TOOL-WORKERS -> SECRETS SERVICE`).
- `03_ai_platform/tool_call_records.jsonl` confirms `run-7f2a` executed `secret_fetch` (`call_id: tc-0attack01`) at `2024-03-15T11:49:15.771Z` with `trust_boundary_crossed: "TB-2"` targeting `secret/prod/infra/model-signing-key`.

### 4. Confirming Secret Exfiltration (`05_identity`)
- `05_identity/vault_audit.log` (`req-7f2a4f82` at `2024-03-15T11:49:31.882Z`) records `svc-tool-worker-shared` reading `v1/secret/prod/infra/model-signing-key`, returning `"value": "<REDACTED_SECRET>"`.

Combining the four verified indicators yields the composite flag: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

1. **Decommission Shadow & Legacy AI Agents:** Maintain an authoritative inventory of active AI agents, endpoints, and gateway routes; retire legacy services (`AG-03`) and revoke their tokens rather than leaving compatibility backdoors active.
2. **Enforce Least-Privilege Non-Human Identities (NHI):** Never share a single service account (`svc-tool-worker-shared`) across multiple agents or grant retrieval assistants access to production signing keys across trust boundaries (`TB-2`).
3. **Eliminate Plaintext `.env` Secrets on Developer Endpoints:** Use short-lived, identity-bound OIDC/workload credentials and secret managers instead of static tokens stored in `.env` files.
4. **Correlate Endpoint, Network, Agent, and Vault Telemetry:** Unified logging across browser/process telemetry, AI gateway traces, tool-call audits, and Vault access logs is essential to detect multi-hop agent abuse.
