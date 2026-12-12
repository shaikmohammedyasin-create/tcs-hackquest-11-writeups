# 10 — Spin Your Luck

- **Challenge Name:** Spin Your Luck
- **Security Category:** Web Exploitation (Client-Side Business Logic Trust & Runtime Tampering)
- **Flag:** `HQ11{REDACTED}`

---

## Objective & Vulnerability Summary

The target web application presents an interactive prize wheel where landing on the **GRAND JACKPOT** wedge claims a vault reward. Under normal conditions, the wheel always lands on losing or near-miss segments.

The vulnerability is **Reliance on Untrusted Client-Side State / Business Logic Validation (CWE-602 / OWASP Top 10 A04 Insecure Design)**: the probability weights, near-miss rigging, and jackpot eligibility flag live in mutable client-side JavaScript (`js/wheel.js`), and the backend `/api/claim-jackpot` endpoint trusts the client's assertion that the wheel landed on `GRAND_JACKPOT` after obtaining a `spinId`.

---

## Investigation & Exploitation Methodology

### 1. Inspecting Client-Side Game Logic
Opening **Browser DevTools → Sources** and inspecting `js/wheel.js` reveals two global structures controlling spin outcomes:
- `WHEEL_CONFIG.jackpotEnabled` is hardcoded to `false`.
- `WHEEL_CONFIG.nearMissProbability` is set to `0.5`.
- `WHEEL_SEGMENTS` holds an array of wheel wedges with individual `weight` values and an `isJackpot` boolean property.

When a spin finishes on `GRAND_JACKPOT`, the frontend sends `POST /api/spins` to receive a `spinId`, then immediately calls `POST /api/claim-jackpot` with `{ "spinId": "<id>", "segmentId": "GRAND_JACKPOT" }`.

### 2. Overriding Client-Side Configuration via DevTools Console
Before spinning the wheel, modify the global configuration and zero out the weights of all non-jackpot segments directly in the browser console:

```javascript
WHEEL_CONFIG.jackpotEnabled = true;
WHEEL_CONFIG.nearMissProbability = 0;
WHEEL_SEGMENTS.forEach(segment => {
  if (!segment.isJackpot) segment.weight = 0;
});
```

### 3. Triggering the Win Flow
Clicking **SPIN THE WHEEL** causes the rigged client-side RNG to select `GRAND_JACKPOT` with 100% probability, request a `spinId` from `POST /api/spins`, and claim the reward via `POST /api/claim-jackpot`, revealing the flag: `HQ11{REDACTED}`.

---

## Remediation & Security Takeaway

1. **Compute Randomness and Outcomes Server-Side:** Prize selection, RNG (`crypto.randomInt`), probability weights, and win validation must execute exclusively on the backend. The frontend should only animate the result returned by `POST /api/spins`.
2. **Never Trust Client-Submitted Win Claims:** `POST /api/claim-jackpot` should look up the server-recorded outcome associated with `spinId` rather than accepting a `segmentId` parameter from the client.
3. **Bind Spin State to Single-Use Server Records:** Mark each `spinId` as consumed atomically upon payout to prevent replay attacks.
