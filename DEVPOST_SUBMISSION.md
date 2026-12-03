# Devpost Submission Package — QNX Global Hackathon 2026

> **Portal:** `https://qnx.devpost.com/`
> **Deadline:** December 15, 2026 · 14:00 EST
> **Primary Track:** Category 4 — **Developer Tooling & Host Tools** (`$4,000` Category Winner / `$10,000` Grand Prize eligible)
> **Bonus Prize Nominations:**
> 1. **Best Codelab or Tutorial** (`$3,500`) — **Direct Public Codelab URL:** `https://liebreich-software.github.io/qnx-guard/codelab.html` (Markdown mirror: `https://github.com/Liebreich-Software/qnx-guard/blob/main/CODELAB.md` · + `examples/` + `scripts/run_qemu_codelab.sh`)
> 2. **Best Use of QNX-specific Technologies** (`$3,500`) — Native QNX 8.0 `mkifs` `.build` ↔ `secpol` Cross-Artifact Correlation, `PROCMGR_AID_*` subrange auditor, QNX `QNT_STACK` (`name="QNX"`, `type=3`) ELF note inspector, `slog2info` parser, and QNX 7.1→8.0 `APS`/`io-sock` migration engine.

---

## 1. Copy-Paste Devpost Project Fields

### Public Links
- **Open-Source Repository (Apache-2.0):** `https://github.com/Liebreich-Software/qnx-guard`
- **Direct Interactive Codelab URL (`$3,500` Bonus Field):** `https://liebreich-software.github.io/qnx-guard/codelab.html`
- **Live Interactive Sample Dashboards:** `https://liebreich-software.github.io/qnx-guard/dashboard-vulnerable.html` (`0/100 Grade F`) · `https://liebreich-software.github.io/qnx-guard/dashboard-hardened.html` (`100/100 Grade A+`)
- **Prebuilt Cross-Platform Binaries (`v1.0.0`):** `https://github.com/Liebreich-Software/qnx-guard/releases/tag/v1.0.0`
- **Demo Video (YouTube, Public, `< 3:00` — Master `02:35` ready):** `[INSERT PUBLIC YOUTUBE URL]`

### Project Name
**QNX-Guard: QNX OS 8.0 Safety, Security Policy & Migration Studio**

### Tagline (<= 60 chars)
Zero-dependency QNX 8.0 secpol, mkifs, ELF & migration auditor

### Built With (Tags)
`qnx-8.0`, `qnx-sdp`, `secpol`, `mkifs`, `slog2`, `qchecksec`, `go`, `sarif`, `qemu`, `iso-26262`, `unece-r155`, `eu-cra`

---

## 2. Devpost Story Sections

### Inspiration
Automotive, robotics, and medical teams adopting **QNX OS 8.0** face an immediate compliance wall: **ISO 26262-6**, **ISO/SAE 21434**, **UNECE R155**, **IEC 62443-4-2**, and the **EU Cyber Resilience Act (EU CRA)** require provable least-privilege isolation, binary hardening, and runtime telemetry. Yet generic Linux scanners (`lynis`, `checksec`, `trivy`) are completely blind to QNX Neutrino's microkernel architecture: they don't understand `mkifs` `.build` scripts, `procnto`'s *last-`-m`-wins* flag rule, `secpolpush` boot-order races, QNX `PROCMGR_AID_*` subrange abilities, QNX's `QNT_STACK` ELF notes, or the breaking QNX 7.1 → 8.0 removals of **Adaptive Partitioning (APS)** and **`io-pkt`**. We built **QNX-Guard** to give every QNX 8.0 engineer an instant, air-gap-ready host auditor, visual `secpol` attack-surface studio, and 15-minute hardening codelab.

### What It Does
- **Cross-Artifact Correlation (`.build` ↔ `.secpol` ↔ ELF ↔ C/C++ ↔ `slog2info`):** Parses all five QNX 8.0 artifacts together and catches cross-file failures (e.g., services started *before* `secpolpush`, `on -T <type>` referencing undeclared policy types, or missing `/proc/boot/secpol.bin`).
- **Authentic QNX 8.0 Kernel & Migration Intelligence:** Enforces QNX 8.0 `procnto` semantics (`-m~r` ASLR, `-mg` shm guard pages, `-U` AArch64 PAC, `procnto-smp-instr` & `qconn` prod blocks) and flags discontinued QNX 7.1 **`APS`** (`[module=aps]`, `sched_aps`, `aps_root`, `SCHED_APS_*`) and **`io-pkt`** references while guiding teams to **`io-sock`**, `SCHED_SPORADIC`, and CPU affinity (`on -R`).
- **Pure-Go `qchecksec`-Compatible ELF Inspector (`qnx-guard checksec`):** Verifies PIE, Full RELRO, NX stack, **QNX's native `QNT_STACK` (`name="QNX"`, `type=3`) ELF note**, Stack Canaries (`__stack_chk_fail`), `_FORTIFY_SOURCE`, insecure `RPATH`/`RUNPATH`, and AArch64 PAC/BTI across Linux, macOS, and Windows hosts without needing target hardware.
- **Interactive HTML Compliance Dashboard & SARIF 2.1.0 CI Gate:** Generates an offline-ready visual dashboard featuring a live **QNX Secpol IPC & Privilege Attack-Surface SVG Graph**, regulatory readiness scorecards, and native SARIF 2.1.0 uploads for GitHub Code Scanning.
- **15-Minute Interactive Codelab (`CODELAB.md` + `docs/codelab.html`):** Takes developers step-by-step from a vulnerable `0/100 (Grade F)` QNX 8.0 Automotive ECU project to a verified `100/100 (Grade A+)` hardened image.

### How We Built It
Written in **100% pure Go 1.24 with zero external runtime dependencies** (only the Go standard library: `debug/elf`, `encoding/json`, `html/template`), compiling into a single ~5.7 MB binary for Linux (`amd64`/`arm64`), macOS (`arm64`), and Windows (`amd64`). Verified with **53 top-level Go tests (112 total test & subtest executions, 100% PASS with `-race`)** including real compiled vulnerable & hardened ELF binaries carrying genuine QNX `QNT_STACK` note sections.

### Challenges We Ran Into
1. **QNX 8.0 Architecture Accuracy:** Verifying primary QNX SDP 8.0 documentation revealed crucial nuances — notably that APS was discontinued in QNX 8.0, `procnto` honors only the *final* `-m` option, and `QNT_STACK` uses ELF note `type=3` where `noexec=1` means `executable: no`. Building our parsers strictly against primary QNX 8.0 docs turned every nuance into a high-value rule.
2. **Cross-Artifact Boot-Order & Policy Graph Analysis:** Correlating `on -T <type>` invocations in `.build` `[+script]` blocks with `.secpol` declarations and `secpolpush` line ordering required a dedicated correlation engine rather than isolated file linters.

### Accomplishments That We're Proud Of
- **Zero-dependency single host binary** running identically on Linux, macOS, and Windows in air-gapped automotive/medical labs.
- **53 top-level / 112 total race-checked tests** with real negative controls proving every rule fires on vulnerable QNX fixtures (`0/100 Grade F`) and clears cleanly on hardened fixtures (`100/100 Grade A+`).
- **Complete 15-Minute Interactive Codelab** (`CODELAB.md` + `docs/codelab.html`) with live progress tracking, before/after QNX 8.0 diffs, and QEMU SDP 8.0 integration script.

### What's Next
- Direct binary `.secpol` (`secpol.bin`) disassembler mode alongside text `.secpol` auditing.
- Live SSH / `qnx-target` streaming collector for continuous `slog2info` + `tracelogger` `.kev` verification inside QNX Developer Desktop / VS Code extension.

---

## 3. Demo Video Script (< 3 Minutes — Target: 2:40)

> **Narration Recommendation:** Use your **own natural human voice** (clean microphone + crisp 1080p terminal & browser screen recording). While Devpost does not explicitly ban TTS, judges in the QNX Global Hackathon strongly favor authentic developer narration demonstrating real command execution and QNX 8.0 domain mastery.

| Time | Visual / Screen | Spoken Script (Concise & Punchy) |
|---|---|---|
| **0:00 – 0:25** | Title slide + split terminal showing `qnx-guard` binary & QNX 8.0 architecture diagram | *"Hi, I'm [Name], and this is **QNX-Guard** — a zero-dependency host auditor, visual secpol studio, and 15-minute hardening codelab built specifically for **QNX OS 8.0**. Automotive and medical teams face strict ISO 26262, UNECE R155, and EU CRA requirements, but generic Linux scanners have zero awareness of QNX's microkernel, `mkifs` buildfiles, `secpol` mandatory access control, or `QNT_STACK` ELF notes."* |
| **0:25 – 1:05** | Terminal: run `./bin/qnx-guard audit ./examples/vulnerable_automotive_ecu --out-dir ./output/vulnerable` -> open `output/vulnerable/dashboard.html` | *"Let's audit a realistic vulnerable QNX 8.0 Automotive ECU. In under a second, QNX-Guard parses the `.build` file, `.secpol` policy, C source, compiled ELF binary, and `slog2info` boot logs — scoring **0 out of 100, Grade F**. Notice what only a QNX-native tool catches: `procnto -mr -m~r` silently disables ASLR because only the last `-m` flag wins; discontinued QNX 7.1 `APS` and `io-pkt` directives break QNX 8.0; services launch before `secpolpush`; and our interactive SVG Attack-Surface Graph highlights over-privileged `mem_phys` and root `/` namespace hijacks in red."* |
| **1:05 – 1:35** | Terminal: run `./bin/qnx-guard checksec ./examples/vulnerable_automotive_ecu/bin` vs `./examples/hardened_automotive_ecu/bin` and `./bin/qnx-guard migrate ./examples/legacy_qnx71_migration` | *"QNX-Guard also includes a pure-Go `qchecksec`-compatible inspector that checks PIE, Full RELRO, Stack Canaries, AArch64 PAC, and QNX's native `QNT_STACK` type-3 ELF note across Linux, macOS, and Windows hosts — plus a dedicated `migrate` command for QNX 7.1 teams moving off APS and `io-pkt` onto `io-sock` and `SCHED_SPORADIC`."* |
| **1:35 – 2:15** | Open `docs/codelab.html` (click Step 2 Before/After diff & Step 3 `qnx-guard fix`), then run `./bin/qnx-guard audit ./examples/hardened_automotive_ecu --out-dir ./output/hardened --fail-on low` -> open `output/hardened/dashboard.html` | *"To help every QNX developer apply these fixes immediately, we built an interactive 15-minute Codelab (`CODELAB.md` and `docs/codelab.html`). Using `qnx-guard fix` to bootstrap least-privilege `secpol` rules, enforcing `secpolpush` first, scoping `mem_phys` ranges, and compiling with `qcc` defaults flips the hardened ECU to **100 out of 100, Grade A+** — 100% PASS across ISO 26262-6, ISO 21434, UNECE R155, IEC 62443, and EU CRA, with a clean cyan IPC graph."* |
| **2:15 – 2:40** | Terminal: `go test -race ./...` (112 passing tests/subtests) + `ls dist/` (Linux/macOS/Windows binaries) + SARIF snippet | *"QNX-Guard ships with zero dependencies, 53 top-level tests (112 race-checked test cases), native Linux/macOS/Windows binaries, and SARIF 2.1.0 GitHub Code Scanning output — all open-source under Apache-2.0. Thanks for watching!"* |

---

## 4. Judge 30-Second Verification Checklist

Judges can verify everything locally with 3 commands (zero network, zero hardware, zero external dependencies):
```bash
make test                                                                        # 53 top-level / 112 total race-checked tests PASS
make demo                                                                        # Vulnerable (0/100 Grade F) vs Hardened (100/100 Grade A+) + migrate + checksec
open output/vulnerable/dashboard.html output/hardened/dashboard.html docs/codelab.html
```
