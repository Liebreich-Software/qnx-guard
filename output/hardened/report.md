# QNX-Guard Safety & Security Compliance Report

- **Target:** `./examples/hardened_automotive_ecu` (`qnx80` / `prod` profile)
- **Readiness Score:** **100 / 100** (Grade **A+**)
- **Artifacts Analyzed:** 5 (`1` buildfiles, `1` secpol files, `1` ELF binaries, `1` log files)
- **Findings:** `0` Critical · `0` High · `0` Medium · `0` Low

## Regulatory Compliance Readiness

| Standard | Status | Readiness | Critical | High | Medium | Low |
|---|---|---:|---:|---:|---:|---:|
| ISO 26262-6 | **PASS** | 100% | 0 | 0 | 0 | 0 |
| ISO/SAE 21434 | **PASS** | 100% | 0 | 0 | 0 | 0 |
| UNECE R155 | **PASS** | 100% | 0 | 0 | 0 | 0 |
| IEC 62443-4-2 | **PASS** | 100% | 0 | 0 | 0 | 0 |
| EU CRA | **PASS** | 100% | 0 | 0 | 0 | 0 |

## ELF Binary Hardening Matrix (`qchecksec`-compatible)

| Binary | Arch | PIE | RELRO | NX | QNT_STACK | Canary | Fortify | PAC |
|---|---|---|---|---|---|---|---|---|
| `bin/sensor_gateway` | EM_AARCH64 | YES | Full | YES | NX (ok) | YES | YES | YES |

## Findings Detail

No security, safety, or QNX 8.0 migration findings detected. Image meets target policy.
