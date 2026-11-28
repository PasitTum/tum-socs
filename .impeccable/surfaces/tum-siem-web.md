---
version: 1
slug: "tum-siem-web"
primary_target: "Tum.Siem.Web"
related_targets: []
---

# Surface Brief — Tum.Siem.Web (TUM-OpenSIEM Operations Console)

- **Scope:** `Tum.Siem.Web` (all 6 primary views, `LoginPage`, shell `Sidebar`/`Header`/`MobileBottomNav`, and supporting modals)
- **Mode:** `operate`

## Direction contract

- **THESIS:** Replace the generic GitHub-dark four-card SaaS dashboard template with a calm, high-precision **Metropolitan Dispatch Slate** operations console where a continuous horizontal telemetry calibration strip and split-pane live triage queue carry the workload without stacked cards, glowing dots, or header clutter.
- **OWN-WORLD:** Warm anodized basalt ground (`#141619`), slate surface (`#1b1e23`), recessed well (`#101215`), hairline borders (`#2b3038` / `#383f4a`), warm bone primary ink (`#edeae2`), muted slate ink (`#9aa1ab`), signal amber (`#d99b26`) strictly for active selection and dispatch focus, muted crimson (`#e05246`) for critical alerts, custody green (`#3ea87a`) for verified integrity. Typography: `IBM Plex Sans Thai` + `Inter` (or `Sarabun` + crisp UI sans) for UI/Thai legibility and `JetBrains Mono` strictly for hashes, timestamps, IPs, and tabular metrics. Zero eyebrows, zero one-sided border accents on rounded boxes, zero decorative status dots, zero nested cards.
- **STORY:** An operator logs in, immediately verifies real system/WORM chain status and live ingestion rate in the top calibration strip, triages incoming threats in a split-pane queue with inline forensic detail, drills into Log Explorer, Attack Graph, Sigma Rules, Compliance, or Deployment using consistent hairline tables and forms, and opens secondary tools (Attack Simulator, Dataset Manager, Cyber Range) from a clean Tools menu instead of a cluttered top bar.
- **FIRST VIEWPORT:** Left navigation rail (`228px`, collapsible on mobile) anchored by brand mark, 6 plain-language routes, and bottom custody readout; right main workspace led by a slim `52px` top bar (page title, verified UTC clock, primary Verify action, compact Tools menu, TH/EN toggle, sign out), followed immediately by a single full-width hairline **Calibration Strip** (4 inline tabular cells separated by 1px vertical rules, replacing 4 floating metric cards), opening straight into a 2-column split-pane (Live Event Dispatch table + Observed Risk Timeline / inline detail).
- **FORM:** Metropolitan Dispatch Slate (`pick`, candidate #3 on grounded list, `seed:e54be16c98af6687`).
- **FINISH:** unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance.
