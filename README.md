# QNX-Guard — Safety, Security Policy & Migration Studio for QNX OS 8.0

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go 1.24](https://img.shields.io/badge/Go-1.24_Zero_Dependencies-00ADD8.svg)](go.mod)
[![Tests](https://img.shields.io/badge/Tests-53_Top--Level_%2F_112_Race--Checked_PASS-22c55e.svg)](#quick-start-30-seconds-zero-external-dependencies)
[![Release](https://img.shields.io/badge/Release-v1.0.0_4--OS_Binaries-0ea5e9.svg)](https://github.com/Liebreich-Software/qnx-guard/releases/tag/v1.0.0)
[![Standards](https://img.shields.io/badge/Standards-ISO_26262_|_ISO_21434_|_UNECE_R155_|_IEC_62443_|_EU_CRA-22c55e.svg)](#compliance-mapping)

> **Live Interactive Codelab (GitHub Pages):** https://liebreich-software.github.io/qnx-guard/codelab.html
> **Live Sample Dashboards:** [Vulnerable ECU (`0/100 Grade F`)](https://liebreich-software.github.io/qnx-guard/dashboard-vulnerable.html) · [Hardened ECU (`100/100 Grade A+`)](https://liebreich-software.github.io/qnx-guard/dashboard-hardened.html)
> **Prebuilt Host Binaries (`v1.0.0`):** [Linux amd64/arm64 · macOS arm64 · Windows amd64](https://github.com/Liebreich-Software/qnx-guard/releases/tag/v1.0.0)
> **Demo Video (`02:35`, `< 3:00` limit):** `[INSERT PUBLIC YOUTUBE URL — 1080p Demo Master Ready]`

**QNX-Guard** is a zero-dependency, cross-platform (**Linux · macOS · Windows**) open-source developer host tool, CI/CD compliance gate, and interactive policy visualizer built specifically for **QNX OS 8.0 (SDP 8.0)**.

Unlike generic Linux scanners, QNX-Guard parses and **cross-correlates** all five native QNX 8.0 system artifacts in a single deterministic pass:
1. **`mkifs` Boot Buildfiles (`.build`)** — `procnto` memory/security flags (including QNX's *last-`-m`-wins* semantics for `-m~r` ASLR, `-mg` guard pages, `-U` AArch64 PAC), `procnto-smp-instr` & `qconn` production leaks, `[+script]` boot ordering, `on -T` / `on -u` sandboxing, `mkifs` syntax & SUID/world-writable IFS entries.
2. **QNX 8.0 Mandatory Access Control Policies (`.secpol` / `.pol`)** — `type`, `attribute`, `allow`, `allow_attach`, `allow_link`, `self:ability` (`PROCMGR_AID_*` matrix + hardware address/UID subrange enforcement), plus an **Interactive SVG IPC & Privilege Attack-Surface Graph** and automatic least-privilege `.secpol` policy generator (`qnx-guard fix`).
3. **Cross-Artifact Correlation Engine (`.build` ↔ `.secpol`)** — Detects daemons launched *before* `secpolpush`, missing `/proc/boot/secpol.bin` payloads, `on -T <type>` referencing undeclared policy types, and dead/orphaned policy types.
4. **Pure-Go `qchecksec`-Compatible ELF Inspector (`qnx-guard checksec`)** — Audits PIE, Full/Partial/None RELRO, NX stack, **authentic QNX `QNT_STACK` (`name="QNX"`, `type=3`) ELF notes**, Stack Canaries (`__stack_chk_fail`), `_FORTIFY_SOURCE`, insecure `DT_RPATH`/`DT_RUNPATH`, AArch64 PAC/BTI `.note.gnu.property`, and production `libubsan`/DWARF leaks.
5. **QNX 7.1 → QNX 8.0 Migration Scanner + `slog2info` / `tracelogger` / C Source Auditor** — Flags discontinued QNX 7.1 **Adaptive Partitioning Scheduler (APS)** (`[module=aps]`, `sched_aps`, `aps_root`, `SCHED_APS_*`) and deprecated **`io-pkt`** references on QNX 8.0 targets (guiding migration to `SCHED_SPORADIC` + CPU affinity and FreeBSD 13.2-based `io-sock`), while also validating runtime `slog2info` logs, QEMU serial boot logs, and C/C++ `procmgr_ability()` / `ThreadCtl(_NTO_TCTL_IO)` / `resmgr_attach` source code.

---

## Architecture: 5-Layer QNX 8.0 Cross-Artifact Engine

```text
  ┌────────────────────────┐      on -T <type>      ┌───────────────────────────┐
  │  qnx8-ecu.build (IFS)  │ ─────────────────────► │  ecu.secpol (MAC Policy)  │
  │  procnto -mrg -U       │  secpolpush + bin      │  allow_attach / channels  │
  │  [+script] boot order  │ ◄───────────────────── │  PROCMGR_AID_* subranges  │
  └───────────┬────────────┘                        └─────────────┬─────────────┘
              │ packages binaries                                 │ governs runtime
              ▼                                                   ▼
  ┌────────────────────────┐                        ┌───────────────────────────┐
  │  ELF Binaries (qcc)    │                        │  slog2info / tracelogger  │
  │  QNT_STACK (type=3)    │                        │  secpol denials / EPERM   │
  │  PIE · RELRO · PAC     │                        │  C/C++ procmgr_ability()  │
  └───────────┬────────────┘                        └─────────────┬─────────────┘
              └──────────────────────┬────────────────────────────┘
                                     ▼
          ┌───────────────────────────────────────────────────────┐
          │   qnx-guard (Single Go 1.24 Binary, 0 External Deps)  │
          │   33 Deterministic Rules · Cross-Artifact Correlator  │
          │   Outputs: Terminal | JSON | SARIF 2.1.0 | HTML SVG   │
          └───────────────────────────────────────────────────────┘
```

---

## Visual Tour

### Before Hardening: Vulnerable QNX 8.0 Automotive ECU (`0/100 · Grade F`)
![QNX-Guard Vulnerable Dashboard](docs/screenshots/dashboard-vulnerable.png)

### After 15-Minute Codelab: Hardened QNX 8.0 Automotive ECU (`100/100 · Grade A+`)
![QNX-Guard Hardened Dashboard](docs/screenshots/dashboard-hardened.png)

### Bonus: 15-Minute Interactive QNX 8.0 Hardening Codelab ([`CODELAB.md`](CODELAB.md) & [`docs/codelab.html`](docs/codelab.html))
![Interactive QNX 8.0 Codelab](docs/screenshots/codelab-interactive.png)

---

## Quick Start (30 Seconds, Zero External Dependencies)

```bash
# 1. Build native binary and compile real ELF test fixtures (with QNX QNT_STACK notes)
make build fixtures

# 2. Run the full race-checked test suite (53 top-level tests / 112 test+subtest cases)
make test

# 3. Audit the vulnerable QNX 8.0 Automotive ECU (writes JSON, SARIF 2.1.0, Markdown, HTML Dashboard)
./bin/qnx-guard audit ./examples/vulnerable_automotive_ecu --out-dir ./output/vulnerable

# 4. Audit the hardened QNX 8.0 Automotive ECU with a strict CI quality gate
./bin/qnx-guard audit ./examples/hardened_automotive_ecu --out-dir ./output/hardened --fail-on low

# 5. Check QNX 7.1 -> QNX 8.0 migration readiness (APS, io-pkt, slogger, on -T)
./bin/qnx-guard migrate ./examples/legacy_qnx71_migration

# 6. Auto-generate a hardened QNX 8.0 .secpol skeleton from any .build file
./bin/qnx-guard fix ./examples/vulnerable_automotive_ecu

# 7. Inspect compiled ELF binaries cross-host (including QNX QNT_STACK note)
./bin/qnx-guard checksec ./examples/hardened_automotive_ecu/bin
```

---

## CLI Command Reference

| Command | Description |
|---|---|
| `qnx-guard audit <path> [flags]` | Full multi-artifact audit + cross-artifact correlation. Flags: `--target qnx80\|qnx71`, `--profile prod\|dev`, `--format terminal\|json\|sarif\|markdown\|html`, `--out-dir <dir>`, `--fail-on critical\|high\|medium\|low\|none`. |
| `qnx-guard fix <path> [--out file]` | Synthesizes a clean least-privilege QNX 8.0 `.secpol` policy directly from discovered `.build` services. |
| `qnx-guard migrate <path>` | Dedicated QNX 7.1 → QNX OS 8.0 migration blocker report (`APS`, `io-pkt`, `slogger`, `aps_root`, `SCHED_APS_*`, missing `on -T`). |
| `qnx-guard checksec <bin-or-dir>` | Standalone `qchecksec`-compatible cross-host ELF security inspector (PIE, RELRO, NX, QNX `QNT_STACK`, Canaries, Fortify, RPATH, AArch64 PAC/BTI). |
| `qnx-guard rules` | Prints all 33 deterministic compliance rules and severities. |

---

## Compliance Mapping

Every rule in `internal/rules/catalog.go` maps deterministically to real clauses across five safety & cybersecurity frameworks:

- **ISO 26262-6** (`Annex D / 7.4.12`, `7.4.14`): Freedom from interference, memory/resource partitioning, deterministic scheduling
- **ISO/SAE 21434** (`10.4.1`): Least privilege & automotive security architecture
- **UNECE R155** (`Annex 5 Part A 4.3`): Preventing unauthorized privilege escalation & exposed debug interfaces (`qconn`)
- **IEC 62443-4-2** (`CR 2.1`, `CR 3.4`, `CR 7.7`): Mandatory access control (`secpol`), binary integrity, least functionality
- **EU Cyber Resilience Act (EU CRA)** (`Annex I Part I (2)` & `(2)(k)`): Secure by default, exploit mitigations, security logging (`slogger2`)

---

## Cross-Platform Host Binaries

Build native static binaries for **Linux (amd64/arm64)**, **macOS (arm64)**, and **Windows (amd64)** with one command:

```bash
make cross-compile
```

---

## QNX Everywhere SDP 8.0 & QEMU Workflow

To pair `qnx-guard` with live **QNX OS 8.0** image compilation and QEMU execution:
1. Follow [`CODELAB.md`](CODELAB.md) (or open [`docs/codelab.html`](docs/codelab.html)).
2. Run [`scripts/run_qemu_codelab.sh`](scripts/run_qemu_codelab.sh) with `QNX_SDP_ENV=~/qnx800/qnxsdp-env.sh`.

---

## License

Licensed under the [Apache License 2.0](LICENSE).
