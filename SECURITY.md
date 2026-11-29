# Security Policy (`TUMOhm/tum-socs`)

> Full security design & governance documentation: [Security Architecture](docs/security/SECURITY_ARCHITECTURE.md) · [Authentication & Authorization](docs/security/AUTHENTICATION_AUTHORIZATION.md) · [RBAC & Tenant Isolation](docs/security/RBAC.md) · [Threat Model](docs/security/THREAT_MODEL.md) · [Audit Logging](docs/security/AUDIT_LOGGING.md)

---

## Supported Versions

TUM-OpenSIEM actively maintains security updates and patches for the following versions:

| Version | Supported |
| ------- | --------- |
| 2.x     | :white_check_mark: |
| 1.x     | :white_check_mark: |
| < 1.0   | :x: |

---

## Reporting a Vulnerability

The TUM-OpenSIEM project takes the security of our codebase, cryptographic ledgers, and telemetry collectors seriously.

If you believe you have discovered a security vulnerability in TUM-OpenSIEM, please **DO NOT** disclose it publicly via GitHub Issues, Discussions, or social media.

Instead, please report it privately:

- **Email:** `security@tum.trust` or `daywakler01@gmail.com`
- **GitHub:** Private Security Advisories in `https://github.com/TUMOhm/tum-socs/security/advisories`
- **Subject:** `[Vulnerability Report] TUM-OpenSIEM: <Brief Summary>`

### What to Include in Your Report
1. Description of the vulnerability and its potential impact.
2. Steps to reproduce the vulnerability (proof-of-concept script, `curl` commands, or sample payload).
3. Component affected (e.g., `TumRingBufferIngestor`, `TamperProofLogChain`, `ClickHouseSinkAdapter`, `SigmaRuleEngine`, `AuthService`).
4. Any proposed remediations or patches.

### Response Targets
- **Initial Response:** Within 24 hours.
- **Triage & Severity Assessment:** Within 72 hours.
- **Remediation & Patch Release:** Coordinated with reporter, typically within 7–14 days.
