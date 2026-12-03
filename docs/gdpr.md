# Data Protection Concept (GDPR)

This document describes which personal data Edge Protection (the software) processes,
on what legal basis, for how long, and with which safeguards. It ships with the
software and is intended for the operator, the operator's data protection
officer (DPO), and their review.

> **Not legal advice.** This is a technical concept that documents the actual
> processing performed by the product. The legal assessment for a specific
> deployment is made by the operator (controller) together with their DPO.

## 1. Roles

Edge Protection is **self-hosted software**: the operator installs and runs it on
their own or rented infrastructure.

- The **controller** within the meaning of Art. 4(7) GDPR is the **operator**. The
  operator decides on the purposes and means of the processing.
- The **authors and distributors of the software** have, in standard operation,
  **no access** to the processed data. In this setup they are **not a processor**:
  there is no data access and no processing on behalf of the operator.
- A **data processing agreement (DPA)** under Art. 28 GDPR is required only if
  a third party (for example a support provider or managed-service provider)
  actually gains access to the operator's personal data through
  **support or a managed service** (e.g. remote maintenance). A template is
  available at [dpa-template.md](dpa-template.md).

## 2. Personal data processed

| Data | Category | Source | Where stored |
|---|---|---|---|
| **IP addresses** (players, scanners, attackers) | personal data (CJEU Breyer, C-582/14) | incoming network traffic | XDP blocklist (volatile), Prometheus (aggregated), Loki (event logs), analysis window (volatile, in RAM) |
| **Operator accounts** | personal data | created by the operator | `users.json` (Argon2id hash, no plaintext) |
| **OIDC identities** | personal data | external identity provider | `users.json` (username/subject; no password) |
| **Audit log** | personal data (username, source IP of the administrative access) | administrative access | `audit.jsonl` |
| **Player count, MOTD** | not personal data | backend status ping | volatile |

End-user chat, game, or profile content is **not** processed: the filter works on
L3/L4, and the sentry reads only the Minecraft handshake (protocol version,
target hostname, state), never payload data.

## 3. Purposes and legal bases

| Purpose | Legal basis |
|---|---|
| Defense against DDoS and abusive traffic; availability and integrity of the service | **Art. 6(1)(f) GDPR** (legitimate interest in network and information security; see Recital 49, which expressly names security measures as a legitimate interest) |
| Administrative access and its logging (audit) | Art. 6(1)(f) (traceability of security-relevant changes) |
| Operator authentication (local/OIDC) | Art. 6(1)(b)/(f) (performance of the operator's contract with its staff) |

Recital 49 states that processing to ensure network and information security,
expressly including the defense against attacks, is a legitimate interest. The
processing is limited to what is necessary for this purpose (data minimisation,
Art. 5(1)(c)).

## 4. Retention and deletion

Defaults; adjustable through configuration. **Shorter periods are better for
privacy; longer periods only with a documented justification.**

| Data set | Default | Deletion |
|---|---|---|
| XDP blocklist entries | per-entry TTL (default 6 h), attack bans are capped | automatic expiry in the kernel |
| Analysis window (top talkers, findings) | only the current and previous window, in RAM | continuously overwritten, not persisted |
| Proposals (rule suggestions with IP) | 7 days after completion | automatic cleanup in the store |
| Prometheus metrics | retention configured (storage budget) | automatic expiry after retention |
| Loki event logs (with IP) | retention configured | automatic expiry |
| Audit log | bounded ring size | oldest entry drops out |
| Operator/OIDC accounts | until deleted by an admin | manually in the dashboard |

**Recommendation:** keep event logs containing full IPs as short as possible
(on the order of days). For longer-term analysis, use pseudonymisation
(section 5).

## 5. Pseudonymisation and aggregation in long-term data

- **Metrics** (Prometheus) are already **aggregated** and contain no individual
  IPs in the long-lived series: traffic rates, verdict counters, blocklist size.
  They are therefore uncritical for long-term storage.
- **Individual IPs** appear only in short-lived data sets (blocklist, analysis
  window, event logs) and are not carried over into the long-lived series.
- For **longer-term attack analysis**, pseudonymisation of the IP is planned
  (e.g. truncating the host part, or a hashed IP with a rotating salt), so that
  patterns (ASN, geo, clustering) are preserved without continuously identifying
  an individual. *(Status: concept only; to be enabled before long-term analysis
  is released.)*

## 6. Data subject rights

Because the processing is based on Art. 6(1)(f), there is in particular a **right
to object** (Art. 21). Practically relevant:

- **Access (Art. 15):** beyond the short-lived data sets, there is generally no
  persistent data for a single IP; metrics are aggregated.
- **Erasure (Art. 17):** blocklist entries and logs expire automatically; a
  targeted unblock is possible through the dashboard.
- **Right to lodge a complaint (Art. 77)** with the competent supervisory
  authority.

Rights are exercised against the **operator** as the controller.

## 7. Technical and organisational measures (Art. 32)

The product provides the following safeguards:

- **Access control:** local login with Argon2id hashing and optional TOTP;
  alternatively or additionally OIDC. Roles (viewer/editor/admin) with least
  privilege.
- **Session security:** HttpOnly/Secure/SameSite cookies, CSRF protection, idle
  and absolute TTL.
- **Transport encryption:** TLS via Caddy (Let's Encrypt); internal services bind
  to loopback.
- **Secrets:** WireGuard keys are never returned through the API; the OIDC client
  secret and license key are write-only; configuration files use mode `0600`.
- **Logging:** audit log of every state-changing administrative action with user,
  action, target, and source IP.
- **Data minimisation in the data path:** processing on L3/L4 or handshake
  metadata only; no payload content.

Operator responsibilities: operating system hardening, backup encryption,
physical security, setting retention, and appointing a DPO where required.

## 8. Third-country transfers

In standard operation there is **no transfer to third countries**: all processing
happens on the operator's infrastructure. When using an external OIDC provider or
a GeoIP data source, the operator must review its location and legal basis.

## 9. Open items

- Enable IP pseudonymisation before releasing long-term analysis (section 5).
- Select a GeoIP/ASN source with a verifiable license and privacy posture
  (see [third-party.md](third-party.md)).
