# NullG — Architecture, Executive Council Audits, Research & Gate Qualification Records

Public documentation index for **`mischa-thisness/nullg`**, consolidating all Executive Council deliberations, primary-source Deep Research dossiers, architecture specifications, and physical `Mac15,7` (`j516s`) hardware gate records.

All documents in this archive have been scrubbed of local workstation paths, hostnames, private IPs, personal emails, and personal metadata.

---

## 1. Executive Council Decision Records

| ID / Date | Verdict | Consensus | Document |
| :--- | :--- | :---: | :--- |
| `CNL-20261207-A518` (2026-12-06) | `PIVOT` (93%) | 6/7 | [Pivot NullG v3.1 to Gated, Hardened v3.2 Baseline](COUNCIL_AUDIT_CNL-20261207-A518.md) |
| `CNL-20261207-3370` (2026-12-07) | `APPROVE_WITH_GATES` (92%) | 7/7 | [Lock Zero-Churn `physproof-system` Phase 1; Defer `nullg-vane` H16/H17 Search](council/CNL-20261207-3370_phase1_physproof_nullg_tacit.md) |
| `CNL-20261209-893E` (2026-12-08) | `REJECT` (95%) | 7/7 | [Reject `nullg-NoCompiler` Integration; Quarantine Mirror & Reallocate TCB Verification](council/CNL-20261209-893E_reject_nocompiler_integration.md) |
| `CNL-20261209-79B8` (2026-12-12) | `APPROVE_WITH_GATES` (94%) | 6/7 | [Rescue CI & Burn-In First; Ship Scoped AlphaProof Code Wave 1B Charter](council/CNL-20261209-79B8_alphaproof_code_nullg_charter.md) |

---

## 2. Repository Security & Verification Audits (`docs/audits/`)

| ID / Date | Scope | Findings | Document |
| :--- | :--- | :---: | :--- |
| `AUD-20261209-CB85DE3` (2026-12-09) | Full repository (`245` files, `62,676` LOC @ `cb85de3`) + all live gates | `14` (`2` Crit · `3` High · `6` Med · `3` Low) | [Full Repository Security, Verification & Packaging Audit (`AUD-20261209-CB85DE3`)](audits/2026-12-09_full_repository_audit_cb85de3.md) |

---

## 3. Deep Research Dossiers (`docs/research/`)

| ID / Date | Grade · Conf | Primary Ratio | Document |
| :--- | :---: | :---: | :--- |
| `DR-20261206-TACIT` (2026-12-07) | `A` · 91% | 95% | [Tacit Research Kernel-Checked Machine-Code Optimization: Applicability to PhysProof & NullG](research/DR-20261206-TACIT_tacit_research_physproof_nullg.md) |
| `DR-20261209-2B02` (2026-12-08) | `A` · 94% | 96.4% | [Integrating `nullg-NoCompiler` (`v0.1.5`) with NullG: AArch64, TCB, Toolchain & Governance](research/DR-20261209-2B02_nocompiler_nullg_evaluation.md) |
| `EXP-20261209-ANNEAL` (2026-12-09) | Empirical | 100% live | [NC-2 Multi-Kernel ExecSeal Hardening & `google/anneal` (`v0.2.0-alpha.16`) `wayland_wire.rs` Experiment](research/2026-12-09_anneal_experiment_and_nc2_hardening.md) |
| `DR-20261209-277E` (2026-12-09) | `B` · 88% | 89% | [AlphaProof Code & DeepMind `code-verification` Adoption Audit for NullG](research/DR-20261209-277E_alphaproof_code_nullg_audit.md) |

---

## 4. Architecture Specifications & Historical Blueprints

- **[Architecture & Design Specification (`v3.2`, Council-Hardened)](ARCHITECTURE.md)** — Canonical 2-core verified Rust + Lean 4 Apple Silicon specification (`boot-policy-core`, `net-policy-core`, `niri`, Limine, `btrfs-overlayfs`).
- **[Archived `v0.1` Exploratory Blueprint (2026-12-06, Superseded)](blueprints/2026-12-06_nullg_v0_1_superseded_blueprint.md)** — Pre-Council exploratory design preserved for provenance.
- **[Signing Key Ceremony & Split-Subkey Policy](SIGNING_KEY_CEREMONY.md)** — Offline Ed25519 certify master & CI signing subkey workflow.

---

## 5. Physical `j516s` Gate 0A–0C Qualification & Burn-In Records

- [Physical `j516s` Gate 0A–0C Qualification Record (`2026-12-07` PASS)](gates/GATE_0A_0C_QUALIFICATION_RECORD.md)
- [Unified Gate 0A–0C Execution Plan](gates/EXECUTION_PLAN_GATE_0A_0C.md)
- [Gate 0A Bring-Up & Smoke Runbook](gates/GATE_0A_RUNBOOK.md) · [Gate 0B Confinement Spec](gates/GATE_0B_CONFINEMENT.md) · [Gate 0C Rollback Spec](gates/GATE_0C_ROLLBACK.md) · [Appendix A: TB4/USB4 PQ Diagnostics](gates/APPENDIX_A_TB4_DIAG.md) · [Dev-Only USB Ethernet Initrd & TB4 Automation Harness](gates/DEV_AUTOMATION_HARNESS.md)
- [14-Day Physical `j516s` Burn-In Log (`2026-12-07` → `2026-12-20`)](burnin/BURNIN_LOG.md)
