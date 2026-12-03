# QNX OS 8.0 Hardening Codelab: From Grade F (0/100) to Grade A+ (100/100) in 15 Minutes

> **Goal:** Audit, migrate, harden, and verify an Automotive ADAS/IVI ECU image targeting **QNX OS 8.0** (QEMU `aarch64le` / `x86_64`) against **ISO 26262-6**, **ISO/SAE 21434**, **UNECE R155**, **IEC 62443-4-2**, and **EU CRA** — using zero-dependency open-source host tooling (`qnx-guard`) and native QNX SDP 8.0 utilities (`secpolcompile`, `mkifs`, `qcc`, `elfnote`, `slog2info`).

- **Estimated Time:** 15 minutes
- **Level:** Intermediate (QNX 7.1 → 8.0 developers, automotive/robotics/medical embedded engineers)
- **Prerequisites:**
  - Go 1.24+ (or prebuilt `qnx-guard` binary for Linux/macOS/Windows)
  - *(Optional for live QEMU boot)* [QNX Everywhere SDP 8.0](https://www.qnx.com/products/everywhere/) (free non-commercial license) + `qemu-system-aarch64` / `qemu-system-x86_64`
- **Interactive Web Version:** Open [`docs/codelab.html`](docs/codelab.html) in any browser for step progress tracking, interactive Before/After diffs, and one-click copy buttons.

---

## Architecture Overview: Why Generic Linux Scanners Miss QNX 8.0 Risks

Generic Linux security tools (`checksec`, `lynis`, `trivy`) have no awareness of QNX Neutrino's microkernel security model. In QNX OS 8.0, safety and cybersecurity are enforced **across five linked artifacts**:

```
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
  │  PIE · RELRO · PAC     │                        │  SIGSEGV / starvation     │
  └────────────────────────┘                        └───────────────────────────┘
```

**`qnx-guard`** parses all five layers **and correlates them together** — catching bugs like starting a daemon *before* `secpolpush`, referencing an undeclared `on -T` type, shipping discontinued QNX 7.1 `APS` / `io-pkt` directives on QNX 8.0, or linking an ELF whose QNX `QNT_STACK` note allows stack execution.

---

## Step 1 (2 min): Build `qnx-guard` and Audit the Vulnerable ECU Baseline

Build the zero-dependency Go host binary and compile the real ELF fixtures:

```bash
make build fixtures
```

Run a full multi-artifact audit on the intentionally vulnerable QNX 8.0 Automotive ECU project:

```bash
./bin/qnx-guard audit ./examples/vulnerable_automotive_ecu --out-dir ./output/vulnerable
```

### What You Should See
- **Score:** `0 / 100` (**Grade F**)
- **Findings:** `23 CRITICAL`, `25 HIGH`, `12 MEDIUM`, `3 LOW` across `.build`, `.secpol`, C source, real ELF binary, and `slog2` boot telemetry.
- **Compliance Matrix:** `FAIL` on all 5 standards (`ISO 26262-6`, `ISO/SAE 21434`, `UNECE R155`, `IEC 62443-4-2`, `EU CRA`).
- Open `./output/vulnerable/dashboard.html` in your browser to inspect the interactive **QNX Secpol IPC & Privilege Attack-Surface Graph** (red nodes indicate over-privileged types).

---

## Step 2 (3 min): Eliminate QNX 8.0 Migration Blockers & Kernel Misconfigurations

Open [`examples/vulnerable_automotive_ecu/qnx8-ecu.build`](examples/vulnerable_automotive_ecu/qnx8-ecu.build) and notice **six critical QNX 8.0 failures**:

1. **Discontinued APS (`QNX8-MIG-001`):** `[module=aps]` and `sched_aps` were **removed in QNX OS 8.0** to support the new constant-time low-latency scheduler. Replace with POSIX `SCHED_SPORADIC`, per-thread runtime clocks, and CPU affinity (`on -R <mask>`).
2. **Deprecated `io-pkt` (`QNX8-MIG-002`):** `io-pkt-v6-hc` is replaced in QNX 8.0 by the FreeBSD 13.2-based **`io-sock`** stack.
3. **ASLR Disabled + Last-`-m`-Wins Trap (`QNX8-BLD-001`, `QNX8-BLD-011`):** Passing `procnto-smp-instr -mr -m~r` silently ignores `-mr` because QNX `procnto` honors **only the last `-m` argument** — turning ASLR off!
4. **Instrumented Kernel & `qconn` in Production (`QNX8-BLD-002`, `QNX8-BLD-003`):** `procnto-smp-instr` and unauthenticated `qconn port=8000` must never ship in production ECUs.
5. **Invalid `mkifs` Syntax & Insecure IFS Permissions (`QNX8-BLD-004/005/009`):** Chained brackets `[uid=0] [gid = 0] [perms=0777]` and SUID `perms=4755` break `mkifs` syntax and violate least privilege.

### Hardened `.bootstrap` Fix
```text
[virtual=aarch64le,raw] .bootstrap = {
    startup-qemu-virt -Dpl011
    PATH=/proc/boot:/bin:/sbin LD_LIBRARY_PATH=/proc/boot:/lib
    # Production kernel: ASLR (-mr) + shm guard pages (-mg) + AArch64 PAC (-U)
    procnto-smp -mrg -U
}
```

### Verify Legacy 7.1 Migration Check
You can also inspect any legacy QNX 7.1 buildfile with the dedicated migration command:
```bash
./bin/qnx-guard migrate ./examples/legacy_qnx71_migration
```

---

## Step 3 (3 min): Enforce QNX 8.0 `secpol` Mandatory Access Control

First, bootstrap a clean least-privilege QNX 8.0 policy skeleton directly from your buildfile services:

```bash
./bin/qnx-guard fix ./examples/vulnerable_automotive_ecu --out /tmp/ecu_starter.secpol
```

Now apply the three golden QNX 8.0 `secpol` hardening rules:

1. **Push Policy FIRST (`QNX8-COR-001/002/004`):** Package `[uid=0 gid=0 perms=0444] /proc/boot/secpol.bin=secpol.bin` in your `.build` file and execute `secpolpush` **before** launching `slogger2`, `io-sock`, or any application daemon.
2. **Sandbox Every Persistent Service (`QNX8-BLD-006/007`):** Launch every service with explicit security type and dedicated non-root UID/GID:
   ```text
   secpolpush
   on -T slogger2_t  -u 20:20   slogger2
   on -T io_sock_t   -u 30:30   io-sock -m pci -d virtio_net
   on -T sensor_gw_t -u 100:100 -R 0x2 sensor_gateway
   on -T diag_t      -u 110:110 -R 0x4 diag_server
   ```
3. **Scope Abilities & Path Attachments (`QNX8-POL-001/002/003`):** Never grant blanket `mem_phys`, `io`, `able_priv`, or `allow_attach ... /;`. Always specify hardware address subranges and narrow `/dev/...` mountpoints:
   ```text
   type sensor_gw_t;
   allow_attach sensor_gw_t /dev/sensor/can0;
   allow sensor_gw_t self:ability { nonroot mem_phys:0x12000000-0x12001000 };
   allow sensor_gw_t slogger2_t:channel connect;
   ```

Compile the binary policy on your QNX SDP 8.0 host:
```bash
source ~/qnx800/qnxsdp-env.sh
secpolcompile -o secpol.bin ecu.secpol
```

---

## Step 4 (2 min): Harden QNX ELF Binaries & C/C++ Source

Compare the vulnerable vs. hardened ELF binaries using `qnx-guard checksec` (pure-Go `qchecksec`-compatible inspector that also validates QNX's **`QNT_STACK` (`name="QNX"`, `type=3`)** ELF note):

```bash
./bin/qnx-guard checksec ./examples/vulnerable_automotive_ecu/bin
./bin/qnx-guard checksec ./examples/hardened_automotive_ecu/bin
```

### Key QNX 8.0 Compiler Hardening Takeaways
- **Always invoke `qcc` / `q++`** (never raw `ntoaarch64-gcc` directly): `qcc` automatically enables **PIE**, **Full RELRO** (`-Wl,-z,relro -Wl,-z,now`), **NX stack** (`QNT_STACK` `executable: no`), and **`-fstack-protector-strong`**.
- **On AArch64 targets**, add **`-mbranch-protection=pac-ret+leaf`** alongside `procnto-smp -U` to block ROP/JOP chains.
- **Verify `QNT_STACK` on QNX host:** `elfnote -t QNT_STACK -p bin/sensor_gateway` (must show `executable : no`).
- **Clean up C source:** Replace `strcpy`/`sprintf` with `strlcpy`/`snprintf`, remove `ThreadCtl(_NTO_TCTL_IO)`, attach resource managers only under `/dev/<service>`, and never pass `PROT_EXEC` to `mmap_device_memory()`.

---

## Step 5 (2 min): Capture QEMU Boot Telemetry & Re-Audit to 100/100 Grade A+

When booting on QNX OS 8.0 QEMU (`./scripts/run_qemu_codelab.sh ./examples/hardened_automotive_ecu`), dump runtime logs from the target:
```bash
# On QNX 8.0 QEMU target:
slog2info > /tmp/slog2_boot.log
```

Now run `qnx-guard` on the hardened project (`examples/hardened_automotive_ecu`):
```bash
./bin/qnx-guard audit ./examples/hardened_automotive_ecu --out-dir ./output/hardened --fail-on low
```

### Expected Result
- **Score:** `100 / 100` (**Grade A+**)
- **Findings:** `0 CRITICAL | 0 HIGH | 0 MEDIUM | 0 LOW`
- **Compliance Matrix:** **100% PASS** across `ISO 26262-6`, `ISO/SAE 21434`, `UNECE R155`, `IEC 62443-4-2`, and `EU CRA`!
- Open `./output/hardened/dashboard.html` — all 5 secpol types are cyan (`SANDBOXED`) with explicit typed IPC arrows and zero over-privileged nodes.

---

## Step 6 (2 min): Add a Zero-Cost CI/CD Quality Gate (GitHub Actions / SARIF)

Drop this workflow into `.github/workflows/qnx-guard.yml` to block PRs that introduce QNX 8.0 regressions or security violations directly in GitHub Code Scanning:

```yaml
name: QNX 8.0 Safety & Security Gate
on: [push, pull_request]
jobs:
  qnx-guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.24"
      - run: go build -o qnx-guard ./cmd/qnx-guard
      - run: ./qnx-guard audit ./ecu-image --target qnx80 --profile prod --out-dir ./qnx-reports --fail-on high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ./qnx-reports/report.sarif
```

---

## Congratulations!
You just took a real QNX OS 8.0 Automotive ECU project from **0/100 (Grade F)** to **100/100 (Grade A+)**, eliminated QNX 7.1→8.0 migration landmines (`APS`, `io-pkt`), locked down kernel memory & MAC `secpol` isolation, verified ELF `QNT_STACK` hardening, and automated SARIF compliance gating.
