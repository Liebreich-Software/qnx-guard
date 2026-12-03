# QNX-Guard Safety & Security Compliance Report

- **Target:** `./examples/vulnerable_automotive_ecu` (`qnx80` / `prod` profile)
- **Readiness Score:** **0 / 100** (Grade **F**)
- **Artifacts Analyzed:** 5 (`1` buildfiles, `1` secpol files, `1` ELF binaries, `1` log files)
- **Findings:** `23` Critical · `25` High · `12` Medium · `3` Low

## Regulatory Compliance Readiness

| Standard | Status | Readiness | Critical | High | Medium | Low |
|---|---|---:|---:|---:|---:|---:|
| ISO 26262-6 | **FAIL** | 0% | 17 | 8 | 4 | 1 |
| ISO/SAE 21434 | **FAIL** | 0% | 7 | 9 | 5 | 0 |
| UNECE R155 | **FAIL** | 0% | 8 | 7 | 5 | 0 |
| IEC 62443-4-2 | **FAIL** | 0% | 19 | 20 | 5 | 1 |
| EU CRA | **FAIL** | 0% | 11 | 7 | 5 | 1 |

## ELF Binary Hardening Matrix (`qchecksec`-compatible)

| Binary | Arch | PIE | RELRO | NX | QNT_STACK | Canary | Fortify | PAC |
|---|---|---|---|---|---|---|---|---|
| `bin/sensor_gateway` | EM_AARCH64 | NO | None | NO | EXEC (FAIL) | NO | NO | NO |

## Findings Detail

| Severity | Rule | Location | Title | Remediation |
|---|---|---|---|---|
| **CRITICAL** | `QNX8-BLD-001` | `qnx8-ecu.build:8` | ASLR explicitly disabled in procnto (-m~r) | Remove '~r' from the final procnto -m argument (or explicitly use '-mr') to keep ASLR active. |
| **CRITICAL** | `QNX8-BLD-002` | `qnx8-ecu.build:20` | Remote debugging daemon (qconn) enabled in production image | Remove qconn from production IFS buildfiles. Use a separate dev buildfile or conditional debug overlay. |
| **CRITICAL** | `QNX8-BLD-002` | `qnx8-ecu.build:34` | Remote debugging daemon (qconn) enabled in production image | Remove qconn from production IFS buildfiles. Use a separate dev buildfile or conditional debug overlay. |
| **CRITICAL** | `QNX8-COR-002` | `qnx8-ecu.build:19` | Service launched BEFORE secpolpush in [+script] | Move 'secpolpush' above all service launches in [+script]. |
| **CRITICAL** | `QNX8-COR-002` | `qnx8-ecu.build:20` | Service launched BEFORE secpolpush in [+script] | Move 'secpolpush' above all service launches in [+script]. |
| **CRITICAL** | `QNX8-COR-002` | `qnx8-ecu.build:21` | Service launched BEFORE secpolpush in [+script] | Move 'secpolpush' above all service launches in [+script]. |
| **CRITICAL** | `QNX8-ELF-001` | `bin/sensor_gateway` | Binary has executable stack (NX disabled / QNT_STACK executable) | Link with '-Wl,-z,noexecstack' and ensure QNT_STACK executable flag is 'no' (verify via 'elfnote -t QNT_STACK -p <bin>'). |
| **CRITICAL** | `QNX8-LOG-002` | `logs/slog2_boot.log:8` | Kernel/process memory fault (SIGSEGV/SIGABRT/stack overflow) in slog2 log | Capture the core/trace with dumper/tracelogger and resolve the memory safety fault before release. |
| **CRITICAL** | `QNX8-MIG-001` | `qnx8-ecu.build:8` | Discontinued Adaptive Partitioning Scheduler (APS) referenced for QNX 8.0 target | Remove APS directives for QNX 8.0. Migrate CPU isolation to sporadic scheduling (SCHED_SPORADIC), per-thread runtime clocks, and explicit CPU affinity (on -R/-C). |
| **CRITICAL** | `QNX8-MIG-001` | `qnx8-ecu.build:15` | Discontinued Adaptive Partitioning Scheduler (APS) referenced for QNX 8.0 target | Remove APS directives for QNX 8.0. Migrate CPU isolation to sporadic scheduling (SCHED_SPORADIC), per-thread runtime clocks, and explicit CPU affinity (on -R/-C). |
| **CRITICAL** | `QNX8-MIG-001` | `qnx8-ecu.build:16` | Discontinued Adaptive Partitioning Scheduler (APS) referenced for QNX 8.0 target | Remove APS directives for QNX 8.0. Migrate CPU isolation to sporadic scheduling (SCHED_SPORADIC), per-thread runtime clocks, and explicit CPU affinity (on -R/-C). |
| **CRITICAL** | `QNX8-MIG-002` | `qnx8-ecu.build:21` | Deprecated legacy io-pkt network stack referenced on QNX 8.0 target | Migrate network startup to 'on -T io_sock_t io-sock' and move driver/stack tunables to io-sock sysctl options. |
| **CRITICAL** | `QNX8-MIG-002` | `qnx8-ecu.build:35` | Deprecated legacy io-pkt network stack referenced on QNX 8.0 target | Migrate network startup to 'on -T io_sock_t io-sock' and move driver/stack tunables to io-sock sysctl options. |
| **CRITICAL** | `QNX8-POL-001` | `ecu.secpol:9` | Unrestricted high-risk process manager ability granted (PROCMGR_AID_*) | Remove unnecessary privileged abilities or constrain them with explicit address/UID subranges (e.g., 'mem_phys:0x1200000-0x1210000', 'setuid:100-110'). |
| **CRITICAL** | `QNX8-POL-001` | `ecu.secpol:9` | Unrestricted high-risk process manager ability granted (PROCMGR_AID_*) | Remove unnecessary privileged abilities or constrain them with explicit address/UID subranges (e.g., 'mem_phys:0x1200000-0x1210000', 'setuid:100-110'). |
| **CRITICAL** | `QNX8-POL-001` | `ecu.secpol:9` | Unrestricted high-risk process manager ability granted (PROCMGR_AID_*) | Remove unnecessary privileged abilities or constrain them with explicit address/UID subranges (e.g., 'mem_phys:0x1200000-0x1210000', 'setuid:100-110'). |
| **CRITICAL** | `QNX8-POL-001` | `ecu.secpol:9` | Unrestricted high-risk process manager ability granted (PROCMGR_AID_*) | Remove unnecessary privileged abilities or constrain them with explicit address/UID subranges (e.g., 'mem_phys:0x1200000-0x1210000', 'setuid:100-110'). |
| **CRITICAL** | `QNX8-POL-001` | `ecu.secpol:10` | Unrestricted high-risk process manager ability granted (PROCMGR_AID_*) | Remove unnecessary privileged abilities or constrain them with explicit address/UID subranges (e.g., 'mem_phys:0x1200000-0x1210000', 'setuid:100-110'). |
| **CRITICAL** | `QNX8-POL-001` | `ecu.secpol:10` | Unrestricted high-risk process manager ability granted (PROCMGR_AID_*) | Remove unnecessary privileged abilities or constrain them with explicit address/UID subranges (e.g., 'mem_phys:0x1200000-0x1210000', 'setuid:100-110'). |
| **CRITICAL** | `QNX8-POL-002` | `ecu.secpol:13` | Overly broad path-space attach/link wildcard ('/' or '/*') | Scope allow_attach/allow_link strictly to dedicated subpaths (e.g., '/dev/can0', '/dev/sensor/lidar'). |
| **CRITICAL** | `QNX8-POL-002` | `ecu.secpol:14` | Overly broad path-space attach/link wildcard ('/' or '/*') | Scope allow_attach/allow_link strictly to dedicated subpaths (e.g., '/dev/can0', '/dev/sensor/lidar'). |
| **CRITICAL** | `QNX8-SRC-005` | `src/sensor_gateway.c:20` | Resource manager attaches directly to root path '/' or maps executable device memory | Attach resource managers only under a dedicated '/dev/<service>' path and map device memory with PROT_READ\|PROT_WRITE\|PROT_NOCACHE (never PROT_EXEC). |
| **CRITICAL** | `QNX8-SRC-005` | `src/sensor_gateway.c:23` | Resource manager attaches directly to root path '/' or maps executable device memory | Attach resource managers only under a dedicated '/dev/<service>' path and map device memory with PROT_READ\|PROT_WRITE\|PROT_NOCACHE (never PROT_EXEC). |
| **HIGH** | `QNX8-BLD-003` | `qnx8-ecu.build:8` | Instrumented kernel (procnto-*-instr) shipped in production profile | Switch .bootstrap to the non-instrumented kernel (e.g., procnto-smp) for production releases. |
| **HIGH** | `QNX8-BLD-004` | `qnx8-ecu.build:32` | World-writable file or binary in IFS buildfile | Restrict IFS permissions to read/execute only (e.g., perms=0555 for binaries, perms=0444 for configs). |
| **HIGH** | `QNX8-BLD-005` | `qnx8-ecu.build:33` | SUID/SGID bit granted on IFS binary | Remove setuid/setgid bits (04xxx/02xxx, +s) and launch the service with 'on -T <type> -u <uid>:<gid>'. |
| **HIGH** | `QNX8-BLD-006` | `qnx8-ecu.build:19` | Persistent service launched without secpol type (missing 'on -T') | Wrap the daemon launch with 'on -T <service_type> -u <uid>:<gid> <binary> ...' after 'secpolpush'. |
| **HIGH** | `QNX8-BLD-006` | `qnx8-ecu.build:20` | Persistent service launched without secpol type (missing 'on -T') | Wrap the daemon launch with 'on -T <service_type> -u <uid>:<gid> <binary> ...' after 'secpolpush'. |
| **HIGH** | `QNX8-BLD-006` | `qnx8-ecu.build:21` | Persistent service launched without secpol type (missing 'on -T') | Wrap the daemon launch with 'on -T <service_type> -u <uid>:<gid> <binary> ...' after 'secpolpush'. |
| **HIGH** | `QNX8-COR-003` | `qnx8-ecu.build:27` | Buildfile 'on -T <type>' references a type not declared in .secpol | Declare the type in your .secpol file with minimal abilities/channels and recompile with secpolcompile. |
| **HIGH** | `QNX8-COR-004` | `qnx8-ecu.build:24` | secpolpush invoked in [+script] but /proc/boot/secpol.bin not packaged in IFS | Add '[uid=0 gid=0 perms=0444] /proc/boot/secpol.bin=secpol.bin' to your .build file. |
| **HIGH** | `QNX8-ELF-002` | `bin/sensor_gateway` | Binary not compiled as Position-Independent Executable (No PIE) | Rebuild with 'qcc' defaults (remove '-nopie') or pass '-fPIE -pie'. |
| **HIGH** | `QNX8-ELF-003` | `bin/sensor_gateway` | Missing Full RELRO (GOT/PLT overwrite exposure) | Link with '-Wl,-z,relro -Wl,-z,now' via qcc/q++. |
| **HIGH** | `QNX8-ELF-004` | `bin/sensor_gateway` | Missing Stack Canary protection (__stack_chk_fail absent) | Compile through 'qcc' / 'q++' or explicitly pass '-fstack-protector-strong'. |
| **HIGH** | `QNX8-ELF-005` | `bin/sensor_gateway` | Insecure RPATH/RUNPATH allows shared library hijacking | Remove insecure RPATH/RUNPATH entries and rely on trusted '/proc/boot' / '/lib' search paths. |
| **HIGH** | `QNX8-LOG-001` | `logs/slog2_boot.log:6` | Security policy denial / EPERM detected in slog2 runtime telemetry | Inspect the denied type and ability in slog2info, grant the minimal scoped permission if legitimate, or block the offending caller. |
| **HIGH** | `QNX8-LOG-001` | `logs/slog2_boot.log:7` | Security policy denial / EPERM detected in slog2 runtime telemetry | Inspect the denied type and ability in slog2info, grant the minimal scoped permission if legitimate, or block the offending caller. |
| **HIGH** | `QNX8-LOG-003` | `logs/slog2_boot.log:2` | Runtime security misconfiguration observed in QEMU / target boot log | Fix the underlying IFS buildfile and re-verify on QEMU QNX 8.0 target. |
| **HIGH** | `QNX8-LOG-003` | `logs/slog2_boot.log:3` | Runtime security misconfiguration observed in QEMU / target boot log | Fix the underlying IFS buildfile and re-verify on QEMU QNX 8.0 target. |
| **HIGH** | `QNX8-LOG-003` | `logs/slog2_boot.log:4` | Runtime security misconfiguration observed in QEMU / target boot log | Fix the underlying IFS buildfile and re-verify on QEMU QNX 8.0 target. |
| **HIGH** | `QNX8-LOG-003` | `logs/slog2_boot.log:5` | Runtime security misconfiguration observed in QEMU / target boot log | Fix the underlying IFS buildfile and re-verify on QEMU QNX 8.0 target. |
| **HIGH** | `QNX8-POL-003` | `ecu.secpol:9` | Unscoped setuid/spawn_setuid/chroot ability without subrange | Restrict with an explicit non-zero subrange (e.g., 'setuid:1000-1050' or 'spawn_setuid:200,201'). |
| **HIGH** | `QNX8-POL-003` | `ecu.secpol:10` | Unscoped setuid/spawn_setuid/chroot ability without subrange | Restrict with an explicit non-zero subrange (e.g., 'setuid:1000-1050' or 'spawn_setuid:200,201'). |
| **HIGH** | `QNX8-POL-004` | `ecu.secpol:17` | Rule references undeclared secpol type | Declare the missing type with 'type <name>;' before referencing it in policy rules. |
| **HIGH** | `QNX8-SRC-001` | `src/sensor_gateway.c:14` | Direct ThreadCtl(_NTO_TCTL_IO) or unrestricted PROCMGR_AID_IO in source | Use narrow _NTO_TCTL_IO_PRIV / memory-mapped ranges governed by secpol 'mem_phys:<start>-<end>' instead of blanket I/O privileges. |
| **HIGH** | `QNX8-SRC-002` | `src/sensor_gateway.c:17` | procmgr_ability() grants dangerous root ability or omits PROCMGR_AOP_LOCK | Move ability definitions into secpol (.secpol), drop root privileges early, and always lock remaining abilities with PROCMGR_AOP_LOCK. |
| **HIGH** | `QNX8-SRC-003` | `src/sensor_gateway.c:10` | Unsafe memory-copy C API (strcpy/gets/sprintf) in QNX service source | Replace with bounds-checked strlcpy/snprintf/memcpy with explicit size validation and enable _FORTIFY_SOURCE=2. |
| **HIGH** | `QNX8-SRC-004` | `src/sensor_gateway.c:26` | Deprecated QNX 7.1 SchedCtl(SCHED_APS_*) call in C/C++ source | Migrate to POSIX SCHED_SPORADIC, per-thread runtime clocks, or CPU runmask affinity. |
| **MEDIUM** | `QNX8-BLD-007` | `qnx8-ecu.build:19` | Persistent service launched as root (missing non-root UID via 'on -u' or '-U') | Assign a dedicated non-root UID/GID using 'on -u <uid>:<gid>' or the service's native '-U <uid>:<gid>' flag. |
| **MEDIUM** | `QNX8-BLD-007` | `qnx8-ecu.build:20` | Persistent service launched as root (missing non-root UID via 'on -u' or '-U') | Assign a dedicated non-root UID/GID using 'on -u <uid>:<gid>' or the service's native '-U <uid>:<gid>' flag. |
| **MEDIUM** | `QNX8-BLD-007` | `qnx8-ecu.build:21` | Persistent service launched as root (missing non-root UID via 'on -u' or '-U') | Assign a dedicated non-root UID/GID using 'on -u <uid>:<gid>' or the service's native '-U <uid>:<gid>' flag. |
| **MEDIUM** | `QNX8-BLD-007` | `qnx8-ecu.build:27` | Persistent service launched as root (missing non-root UID via 'on -u' or '-U') | Assign a dedicated non-root UID/GID using 'on -u <uid>:<gid>' or the service's native '-U <uid>:<gid>' flag. |
| **MEDIUM** | `QNX8-BLD-007` | `qnx8-ecu.build:28` | Persistent service launched as root (missing non-root UID via 'on -u' or '-U') | Assign a dedicated non-root UID/GID using 'on -u <uid>:<gid>' or the service's native '-U <uid>:<gid>' flag. |
| **MEDIUM** | `QNX8-BLD-009` | `qnx8-ecu.build:32` | Invalid mkifs attribute syntax (spaces around '=' or chained '[...]' blocks) | Combine attributes into one bracket block with no spaces around '=', e.g. '[uid=100 gid=100 perms=0555]'. |
| **MEDIUM** | `QNX8-BLD-009` | `qnx8-ecu.build:32` | Invalid mkifs attribute syntax (spaces around '=' or chained '[...]' blocks) | Combine attributes into one bracket block with no spaces around '=', e.g. '[uid=100 gid=100 perms=0555]'. |
| **MEDIUM** | `QNX8-BLD-011` | `qnx8-ecu.build:8` | Multiple -m options passed to procnto (only the last takes effect) | Consolidate all memory flags into a single '-m' argument (e.g., '-mrg'). |
| **MEDIUM** | `QNX8-ELF-006` | `bin/sensor_gateway` | Sanitizer (libubsan) or unstripped DWARF debug info present in production binary | Disable '-fsanitize=undefined' and strip symbols (keep separate .sym files offline) for production releases. |
| **MEDIUM** | `QNX8-LOG-004` | `logs/slog2_boot.log:9` | Real-time scheduling anomaly detected in tracelogger / traceprinter output | Review thread priorities, use priority inheritance mutexes, and bound CPU utilization with sporadic scheduling or affinity. |
| **MEDIUM** | `QNX8-POL-005` | `ecu.secpol:9` | Deprecated aps_root ability present in QNX 8.0 security policy | Remove 'aps_root' from QNX 8.0 security policies. |
| **MEDIUM** | `QNX8-POL-006` | `ecu.secpol:9` | Overly broad channel_connect wildcard or self-transition abuse | Replace bare 'channel_connect' with explicit typed channel rules: 'allow <client_t> <server_t>:channel connect;'. |
| **LOW** | `QNX8-BLD-008` | `qnx8-ecu.build:8` | Shared-memory guard pages not enabled on procnto (-mg) | Add 'g' to procnto's effective -m option (e.g., 'procnto-smp -mrg') for safety-critical builds. |
| **LOW** | `QNX8-COR-005` | `ecu.secpol` | Unused secpol type declared in policy but never referenced in buildfile | Verify whether the type is spawned dynamically via secpol_posix_spawnattr_settypeid(); otherwise prune unused types. |
| **LOW** | `QNX8-ELF-007` | `bin/sensor_gateway` | AArch64 binary missing Pointer Authentication (PAC) / BTI hardening | Compile AArch64 binaries with '-mbranch-protection=pac-ret+leaf' and enable 'procnto -U' on PAC-capable silicon. |
