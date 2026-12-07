# Changelog

All notable changes to **`nullg-aurora`** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial public repository scaffold for **`nullg-aurora`** — the Arch Linux ARM (`aarch64`) + Aurora Silicon distribution producer for **NullG** (`nullg`).
- Council-hardened **v3.2 Architecture & Design Specification** ([`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)), including **Appendix A** (opt-in TB4/USB4 `mlkem768x25519-sha256` post-quantum bring-up diagnostic profile).
- Full 7-seat Executive Council Decision Record **`CNL-20261207-A518`** ([`docs/COUNCIL_AUDIT_CNL-20261207-A518.md`](docs/COUNCIL_AUDIT_CNL-20261207-A518.md)) documenting primary-source tie-breaker verifications, fault-line rulings, and armed Gate 0A–0C kill criteria.
- Mandatory **TCB & Explicit Non-Claims Specification** ([`VERIFICATION.md`](VERIFICATION.md)) defining the two-core Lean 4 scope (`boot-policy-core`, `net-policy-core`), nightly/stable compilation firewall, and executable negative controls.
- Gate-driven execution roadmap ([`ROADMAP.md`](ROADMAP.md)) anchored by the 48-hour physical `j516s` positive-control smoke test and `2026-12-20` mandatory revisit gate.
- OLED × Google Neon visual suite (`docs/assets/hero-banner.png`, `docs/assets/social-preview.png`, `docs/assets/architecture.png`, `docs/assets/logo.svg`, `docs/assets/icon.png`).
